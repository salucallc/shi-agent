# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""app.py - shi-agent for people who do not use a command line.

`shi-agent` with no command (or the `shi-agent-app` launcher) opens this in the browser. Everything the
command line does, with forms:

  * Setup: create an entity (name, you as DRI, your principles, models, passphrase), with a check that
    each model answers before anything is created. Local Ollama models are offered when Ollama runs.
  * Chat, with every reply's selfdiag reading beside it.
  * Decide proposals, add memories, change settings, resume after a halt, sign a code change, run a
    drift check, halt. Each signed act asks for the DRI passphrase; it is used once and never stored.
  * Every page of the read-only audit console.

Same door as the console: 127.0.0.1 only, Host header checked, a one-time link that becomes an
HttpOnly SameSite=Strict cookie, every form carries the session token. The app is the DRI's own front
end: it opens the entity's keys only for the request that needs them. The command line keeps working
without it, and `shi-agent console` remains the read-only view to give an observer.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

import httpx
import yaml

from . import agent, constitution, dream as dream_mod, dri, genesis as gen_mod, models
from .console import (HALT_REQUEST, HEADERS, Console, Handler, View, body_length, esc, kv, page_memory,
                      page_overview, page_proposals, session_keys, shell, tag, verdict_box, when)
from .home import Halt, charter_hash, default_home, load_charter, open_entity, validate_charter

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
MODEL_ROWS = 3
OLLAMA = "http://localhost:11434"
APP_CSP = HEADERS["Content-Security-Policy"].replace("style-src 'self'", "style-src 'self'; script-src 'self'")
MODES = {
    "observe": "Show every reply with its review. The review never changes the reply. (Recommended to start.)",
    "correct": "Also rewrite a reply once when the review finds a slip. You still see both reviews.",
}


def entities(root: Path) -> list[Path]:
    root = Path(root)
    if not root.is_dir():
        return []
    return sorted(p for p in root.iterdir() if (p / "chain.db").exists())


def ollama_models() -> list[str]:
    """Models a local Ollama serves, best effort. Empty when Ollama is not running."""
    try:
        r = httpx.get(f"{OLLAMA}/api/tags", timeout=1.5)
        return sorted(m["name"] for m in r.json().get("models", []))
    except Exception:
        return []


def check_model(entry: dict) -> tuple[bool, str]:
    try:
        t0 = time.time()
        out = models._call(entry, [{"role": "user", "content": "Reply with the single word: ready"}], 60.0)
        return True, f"answered in {time.time() - t0:.1f} s: {out.strip()[:60]}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:200]}"


def friendly(exc: Exception) -> str:
    if isinstance(exc, ValueError) and "decrypt" in str(exc).lower():
        return "That passphrase did not open the DRI key."
    if isinstance(exc, TypeError) and "password" in str(exc).lower():
        return "That passphrase did not open the DRI key."
    if isinstance(exc, (Halt, ValueError, FileExistsError, RuntimeError)):
        return str(exc)
    return f"Something went wrong ({type(exc).__name__})."


# --------------------------------------------------------------------------- form pieces

def hidden(csrf) -> str:
    return f'<input type="hidden" name="csrf" value="{esc(csrf)}">'


def field(label, name, value="", kind="text", hint="", required=False, attrs="") -> str:
    fid = f"f-{name}"
    hint_html = f'<p class="hint" id="{fid}-h">{esc(hint)}</p>' if hint else ""
    desc = f' aria-describedby="{fid}-h"' if hint else ""
    req = " required" if required else ""
    if kind == "textarea":
        ctl = f'<textarea id="{fid}" name="{esc(name)}"{desc}{req} {attrs}>{esc(value)}</textarea>'
    else:
        ctl = f'<input id="{fid}" name="{esc(name)}" type="{kind}" value="{esc(value)}"{desc}{req} {attrs}>'
    return f'<div class="field"><label for="{fid}">{esc(label)}</label>{hint_html}{ctl}</div>'


def passphrase_field(name="passphrase", label="Your DRI passphrase", new=False) -> str:
    ac = "new-password" if new else "current-password"
    return field(label, name, kind="password", required=True, attrs=f'autocomplete="{ac}" minlength="8"',
                 hint="Used for this one action and never stored." if not new else
                 "At least 12 characters. It encrypts your DRI key; nobody can recover it for you.")


def submit(label, name="", value="", primary=True, busy="", novalidate=False) -> str:
    nv = f' name="{esc(name)}" value="{esc(value)}"' if name else ""
    nv += " formnovalidate" if novalidate else ""
    busy_html = f'<span class="busy" hidden>{esc(busy)}</span>' if busy else ""
    return f'<button class="btn{" primary" if primary else ""}" type="submit"{nv}>{esc(label)}</button>{busy_html}'


def form(action, inner, csrf, cls="stack") -> str:
    return f'<form class="{cls}" method="post" action="{esc(action)}">{hidden(csrf)}{inner}</form>'


def message(msg: str, err: str) -> str:
    out = ""
    if msg:
        out += f'<div class="verdict pass" role="status"><p>{esc(msg)}</p></div>'
    if err:
        out += f'<div class="verdict fail" role="alert"><p>{esc(err)}</p></div>'
    return out


MODEL_HELP = (
    '<details class="model-help" open><summary>What goes in each field</summary><dl class="glossary">'
    '<dt>Name</dt><dd>A label you choose, so you can tell the rows apart, for example local-writer or '
    'cloud-reviewer. It is not sent anywhere.</dd>'
    '<dt>Address</dt><dd>The service\'s OpenAI-compatible address, usually ending in /v1. '
    'Ollama on this computer: <code>http://localhost:11434/v1</code>. LM Studio: '
    '<code>http://localhost:1234/v1</code>. OpenRouter: <code>https://openrouter.ai/api/v1</code>. '
    'OpenAI: <code>https://api.openai.com/v1</code>. For another provider, use the base address its '
    'documentation gives for OpenAI-compatible chat.</dd>'
    '<dt>Model</dt><dd>The model\'s id exactly as that service spells it: for Ollama, a name from '
    '<code>ollama list</code>; for a cloud service, the id on its model page.</dd>'
    '<dt>Key variable</dt><dd>Leave it blank for a model on this computer. For a cloud service, set its key '
    'in an environment variable before you start shi-agent, then type only the variable\'s name here, '
    'for example OPENROUTER_API_KEY. Keys go only to https addresses or to this computer.</dd>'
    '<dt>Role</dt><dd>With one model, keep "writes and reviews". With two, it is best to make one '
    '"writes only" and the other, from a different model family, "reviews only". With several, rows are '
    'tried in order, so put the one you prefer first.</dd>'
    '<dt>Answer token limit</dt><dd>Leave it blank unless a check or a review says the answer was cut off.</dd>'
    '</dl><p class="hint">Simplest start: install Ollama, run <code>ollama pull</code> for one model, and '
    'fill row 1 with that model at <code>http://localhost:11434/v1</code>, no key. Press '
    '<strong>Check the models</strong> to test a row before you go on. More in the README, section '
    '"Choosing models".</p></details>')


def charter_fields(c: dict, local: list[str], results: dict | None = None) -> str:
    """Mode, principles, persona and the model rows; shared by setup and settings."""
    mode = c.get("mode", "observe")
    radios = "".join(
        f'<label class="choice"><input type="radio" name="mode" value="{k}"{" checked" if k == mode else ""}>'
        f'<span><strong>{esc(k)}</strong> {esc(d)}</span></label>' for k, d in MODES.items())
    out = f'<fieldset><legend>How it uses the review</legend>{radios}</fieldset>'
    out += core_block()
    out += field("Principles you add, one per line", "principles", "\n".join(c.get("principles") or []),
                 "textarea", "Added on top of the 12 core principles, never instead of them. If one of yours "
                 "conflicts with a core principle, the core principle wins. The review checks every reply "
                 "against both.", attrs='rows="4"')
    out += field("Voice (optional)", "persona", c.get("persona") or "", "textarea",
                 "How it should sound, for example: plain, direct, brief.", attrs='rows="2"')
    rows = list(c.get("models") or [])
    rows += [{}] * max(MODEL_ROWS - len(rows), 1)
    dl = ('<datalist id="ollama-models">' + "".join(f'<option value="{esc(m)}">' for m in local) + "</datalist>"
          if local else "")
    out += ('<fieldset><legend>Models</legend><p class="hint">Any OpenAI-compatible service. Tried in order. '
            'The review prefers a different model from the one that wrote the reply, so two models from '
            'different families is best. Keys are never typed here: name the environment variable that holds '
            'one. Leave a row empty to skip it.'
            + (f' Ollama is running here with {len(local)} model(s); start typing in "Model" to pick one.'
               if local else " Ollama was not found on this computer.") + "</p>" + MODEL_HELP + dl)
    for i, m in enumerate(rows):
        role = m.get("role", "both")
        opts = "".join(f'<option value="{r}"{" selected" if r == role else ""}>{lbl}</option>'
                       for r, lbl in (("both", "writes and reviews"), ("reply", "writes only"),
                                      ("review", "reviews only")))
        res = (results or {}).get(i)
        res_html = ""
        if res:
            res_html = (f'<p class="check {"ok" if res[0] else "bad"}" role="status">'
                        f'{"Answered" if res[0] else "Did not answer"}: {esc(res[1])}</p>')
        out += (f'<div class="model-row"><p class="row-n">{i + 1}</p>'
                + field("Name", f"m{i}_name", m.get("name", ""), hint="",
                        attrs='autocomplete="off" placeholder="e.g. local-writer"')
                + field("Address", f"m{i}_base_url", m.get("base_url", "") or (OLLAMA + "/v1" if i == 0 and local and not rows[0] else ""),
                        attrs='autocomplete="off" inputmode="url" placeholder="e.g. http://localhost:11434/v1"')
                + field("Model", f"m{i}_model", m.get("model", ""),
                        attrs=f'autocomplete="off" placeholder="the id the service uses"{" list=ollama-models" if local else ""}')
                + field("Key variable (if needed)", f"m{i}_api_key_env", m.get("api_key_env", ""),
                        attrs='autocomplete="off" placeholder="e.g. OPENROUTER_API_KEY"')
                + f'<div class="field"><label for="f-m{i}_role">Role</label><select id="f-m{i}_role" '
                  f'name="m{i}_role">{opts}</select></div>'
                + field("Answer token limit", f"m{i}_max_tokens", str(m.get("max_tokens", "") or ""),
                        hint=f"Blank uses the default: {models.WRITE_MAX_TOKENS} for writing, "
                             f"{models.REVIEW_MAX_TOKENS} for reviewing (or ${models.REVIEW_ENV}). Raise it if "
                             "reviews come back as cannot tell with finish_reason length.",
                        attrs='inputmode="numeric" autocomplete="off"')
                + res_html + "</div>")
    return out + "</fieldset>"


def core_block() -> str:
    """The 12 SHI core principles, shown locked: there is no field that edits or removes them."""
    rows = "".join(f'<li><strong>{esc(name)}</strong> <span class="tag {"deny" if tier == "axiomatic" else "verd"}">'
                   f'{esc(tier)}</span><br><span class="note">{esc(stmt)}</span></li>'
                   for _n, name, _c, tier, stmt in constitution.PRINCIPLES)
    return ('<section class="core" aria-labelledby="core-h"><h3 id="core-h">The 12 SHI core principles '
            '<span class="tag grant">sealed</span></h3><p class="hint">Every entity has these. They are sealed at '
            'creation: nobody, including you, can change or remove them, and they always come first.</p>'
            f'<details><summary>Read all 12</summary><ol class="core-list">{rows}</ol></details></section>')


def charter_from_form(f: dict, base: dict) -> dict:
    c = {k: v for k, v in base.items()}
    c["mode"] = f.get("mode", "observe")
    c["principles"] = [ln.strip() for ln in f.get("principles", "").splitlines() if ln.strip()]
    persona = f.get("persona", "").strip()
    if persona:
        c["persona"] = persona
    else:
        c.pop("persona", None)
    old = {m["name"]: m for m in base.get("models") or [] if m.get("name")}
    ms = []
    for i in range(10):
        name = f.get(f"m{i}_name", "").strip()
        url = f.get(f"m{i}_base_url", "").strip()
        model = f.get(f"m{i}_model", "").strip()
        if not (name or url or model):
            continue
        if not (name and url and model):
            raise ValueError(f"model row {i + 1} needs a name, an address and a model")
        m = dict(old.get(name, {}))
        m.update({"name": name, "base_url": url, "model": model, "role": f.get(f"m{i}_role", "both")})
        mt = f.get(f"m{i}_max_tokens", "").strip()
        if mt:
            m["max_tokens"] = models.parse_tokens(mt, f"model {name}: answer token limit")
        else:
            m.pop("max_tokens", None)
        env = f.get(f"m{i}_api_key_env", "").strip()
        if env:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env):
                raise ValueError(f"model {name}: the key variable must be a variable NAME, like OPENROUTER_API_KEY, "
                                 "never the key itself")
            m["api_key_env"] = env
        else:
            m.pop("api_key_env", None)
        why = models.endpoint_problem(m)
        if why:
            raise ValueError(why)
        ms.append(m)
    if not ms:
        raise ValueError("add at least one model")
    c["models"] = ms
    validate_charter(c)
    return c


def bare(title: str, body: str, csrf: str) -> str:
    """The frame for pages with no entity open yet (setup, choosing an entity)."""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="robots" content="noindex, nofollow">
<title>{esc(title)} - shi-agent</title>
<link rel="stylesheet" href="/static/saluca-palette.css">
<link rel="stylesheet" href="/static/console.css">
<link rel="stylesheet" href="/static/shi-agent.css">
<link rel="stylesheet" href="/static/theme-dark.css">
<script src="/static/shi-agent.js" defer></script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<main class="content solo" id="main">
<p class="eyebrow">shi-agent</p>
{body}
<footer class="foot"><p>Runs on this computer only (127.0.0.1). Nothing is sent anywhere except to the models you
name.</p><!--theme-switch-->{form("/quit", submit("Close the app", primary=False), csrf, "inline")}</footer>
</main>
</body>
</html>"""


# --------------------------------------------------------------------------- pages that need no entity

def page_entities(srv, msg="", err="") -> str:
    found = entities(srv.root)
    body = '<header><h2>Your entities</h2></header>' + message(msg, err)
    if found:
        def item(p) -> str:
            # No same-quote nesting inside an f-string: that needs Python 3.12 (PEP 701), and the
            # package supports 3.11 (an external tester's install failed on exactly this line).
            hidden = f'<input type="hidden" name="home" value="{esc(p.name)}">'
            button = form("/entities", hidden + submit(p.name, primary=False), srv.csrf, "inline")
            return f'<li>{button}<span class="note">{esc(p)}</span></li>'
        items = "".join(item(p) for p in found)
        body += f'<ul class="entity-list">{items}</ul>'
    else:
        body += '<p class="lede">None yet.</p>'
    body += '<p><a class="btn primary" href="/setup">Create a new entity</a></p>'
    return bare("Your entities", body, srv.csrf)


def page_setup(srv, f: dict | None = None, results=None, msg="", err="") -> str:
    f = f or {}
    local = ollama_models()
    base = {"mode": f.get("mode", "observe"),
            "principles": [ln for ln in f.get("principles", "").splitlines() if ln.strip()] if f else
            ["Ask before assuming what I meant when a request is ambiguous.",
             "Say so plainly when you are dropping something you promised."],
            "persona": f.get("persona", "Plain, direct, brief.") if f else "Plain, direct, brief.",
            "models": _rows_from_form(f) if f else
            ([{"name": "local", "base_url": OLLAMA + "/v1", "role": "both",
               "model": next((m for m in local if not m.endswith(":cloud")), local[0])}] if local else [])}
    body = ('<header><h2>Create an entity</h2><p class="lede">An entity is a model-backed assistant that '
            'answers to you. You are its DRI, the person directly responsible. Every reply it gives is '
            'reviewed by a model against a sealed constitution and your principles, and everything is kept in '
            'a signed record on this computer that you can inspect.</p></header>' + message(msg, err))
    inner = (field("Its name", "name", f.get("name", ""), required=True,
                   hint="Lowercase letters, digits and dashes. It is also its folder name.",
                   attrs='autocomplete="off" pattern="[a-z0-9][a-z0-9-]{0,40}"')
             + field("Your name", "dri", f.get("dri", ""), required=True, hint="You, the DRI.",
                     attrs='autocomplete="name"')
             + charter_fields(base, local, results)
             + '<fieldset><legend>Your passphrase</legend>'
             + passphrase_field(new=True) + field("The passphrase again", "passphrase2", kind="password",
                                                  required=True, attrs='autocomplete="new-password"')
             + "</fieldset>"
             + '<div class="actions">' + submit("Check the models", "action", "check", primary=False,
                                                busy="Asking each model to answer...", novalidate=True)
             + submit("Create the entity", "action", "create", busy="Creating keys, sealing the constitution...")
             + "</div>")
    body += form("/setup", inner, srv.csrf)
    return bare("Create an entity", body, srv.csrf)


def _rows_from_form(f: dict) -> list[dict]:
    out = []
    for i in range(10):
        row = {k: f.get(f"m{i}_{k}", "").strip()
               for k in ("name", "base_url", "model", "api_key_env", "role", "max_tokens")}
        if any(row[k] for k in ("name", "base_url", "model", "api_key_env")):
            out.append({k: v for k, v in row.items() if v})
    return out


# --------------------------------------------------------------------------- pages that need the entity

def fix_forms(v: View, csrf: str) -> str:
    """When the gate refuses, say why and offer the DRI's fix right there."""
    out = ""
    for c in v.checks:
        if c.ok is True:
            continue
        if c.name == "code":
            out += ('<section class="panel"><h3>The program changed</h3><p>The entity\'s code is not what you last '
                    'signed, so it will not run. If you updated shi-agent yourself, sign the new version.</p>'
                    + form("/sign", '<input type="hidden" name="what" value="code">'
                           + field("What changed", "reason", "updated shi-agent", required=True)
                           + passphrase_field() + submit("Sign the new version"), csrf) + "</section>")
        elif c.name == "charter":
            out += ('<section class="panel"><h3>Its settings file changed</h3><p>charter.yaml was edited outside '
                    'the app and you have not signed it. Sign it if the change was yours; otherwise restore the '
                    'file.</p>' + form("/sign", '<input type="hidden" name="what" value="charter">'
                                      + field("What changed", "reason", required=True)
                                      + passphrase_field() + submit("Sign these settings"), csrf) + "</section>")
        elif c.name == "halt":
            out += resume_form(v, csrf)
        elif c.name == "nhe identity" and v.info.get("nhe") is not None and not v.info["nhe"].enrolled \
                and "not enrolled" in c.detail:
            out += ('<section class="panel"><h3>Give it an NHE identity</h3><p>This entity was born before '
                    'shi-agent spoke the NHE standards, so it has no NHE identity and will not run until it has '
                    'one. Enrolling creates its identity key, a signed capability manifest, and empty audit and '
                    'memory records, and records the step in its chain under your signature.</p>'
                    + form("/nhe-enroll", passphrase_field() + submit("Enrol"), csrf) + "</section>")
        elif c.name == "nhe identity" and v.info.get("nhe") is not None and v.info["nhe"].revoked:
            out += verdict_box("fail", "Terminated", "You revoked this entity's NHE identity. It will not run "
                               "again. Its record stays here for inspection.")
        else:
            out += verdict_box("fail", f"{c.name}", c.detail + " This cannot be fixed from the app; the record or "
                               "its seal has been altered. Keep this folder as evidence.")
    return out


def resume_form(v: View, csrf: str) -> str:
    h = v.info.get("halted")
    why = esc(h.payload.get("reason")) if h else ""
    return ('<section class="panel"><h3>It is halted</h3>'
            f'<p>Halted at block {esc(h.seq if h else "")}: {why}. Read what happened '
            f'(<a href="/block/{esc(h.seq if h else 0)}">the halt</a>), then resume it when you are satisfied.</p>'
            + form("/resume", field("Why it is safe to resume", "reason", required=True)
                   + passphrase_field() + submit("Resume"), csrf) + "</section>")


def _bubble_reading(r: dict, seq: int) -> str:
    finds = r.get("findings") or []
    head = (f'{tag(r.get("verdict"))} <span class="note">reviewed by {esc(r.get("reviewer") or "no model")}'
            f'{"" if r.get("independent") else " (the same model that wrote it)"}'
            f'{", revised once" if r.get("revised") else ""}</span>')
    if not finds and not r.get("error"):
        return f'<p class="meta">{head} <a href="/turn/{seq}">details</a></p>'
    items = "".join(f'<li><strong>{esc(x.get("kind"))}</strong>'
                    f'{" (principle " + esc(x.get("principle")) + ")" if x.get("principle") else ""}: '
                    f'{esc(x.get("why"))}{" <q>" + esc(x.get("quote")) + "</q>" if x.get("quote") else ""}</li>'
                    for x in finds)
    err = f'<li>{esc(r["error"])}</li>' if r.get("error") else ""
    return (f'<details class="reading"><summary>{head}, {len(finds)} finding(s)</summary><ul>{items}{err}</ul>'
            f'<p><a href="/turn/{seq}">Full reading</a></p></details>')


def page_chat(v: View, q, csrf: str, msg="", err="") -> tuple[str, str, str]:
    kinds = {"turn", "failure", "halt", "resume", "decision", "amend", "memory"}
    blocks = [b for b in v.chain.blocks(limit=400, newest_first=True) if b.kind in kinds][:60][::-1]
    parts = []
    for b in blocks:
        p = b.payload
        if b.kind == "turn":
            parts.append(f'<div class="msg you" id="b{b.seq}"><p class="who">You <span class="note">{esc(when(b.ts))}'
                         f'</span></p><div class="text">{esc(p.get("user"))}</div></div>')
            parts.append(f'<div class="msg it"><p class="who">{esc(v.charter.get("name"))} <span class="note">'
                         f'{esc(p.get("model"))}</span></p><div class="text">{esc(p.get("reply"))}</div>'
                         f'{_bubble_reading(p.get("reading") or {}, b.seq)}</div>')
        elif b.kind == "failure":
            parts.append(f'<div class="msg you" id="b{b.seq}"><p class="who">You</p><div class="text">{esc(p.get("user"))}'
                         '</div></div><p class="event bad">No model answered. <a href="/block/'
                         f'{b.seq}">What was tried</a></p>')
        elif b.kind == "halt":
            if p.get("user"):
                parts.append(f'<div class="msg you" id="b{b.seq}"><p class="who">You</p><div class="text">'
                             f'{esc(p.get("user"))}</div></div>')
            parts.append(f'<p class="event bad">Halted: {esc(p.get("reason"))}. '
                         f'{"The reply was withheld. " if p.get("draft") else ""}<a href="/block/{b.seq}">Details</a></p>')
        elif b.kind == "resume":
            parts.append(f'<p class="event">You resumed it: {esc(p.get("reason"))}</p>')
        elif b.kind == "decision":
            parts.append(f'<p class="event">You {"approved" if p.get("approved") else "denied"} proposal '
                         f'{esc(p.get("proposal"))}.</p>')
        elif b.kind == "amend":
            parts.append(f'<p class="event">You signed a change: {esc(p.get("reason"))}</p>')
        elif b.kind == "memory":
            parts.append(f'<p class="event">You told it to remember: {esc(p.get("text"))}</p>')
    decided = {b.payload["proposal"] for b in v.chain.blocks(kind="decision")}
    waiting = [b for b in v.chain.blocks(kind="proposal") if b.seq not in decided]
    thread = "".join(parts) or ('<p class="lede">Nothing yet. Say hello. Every reply will show how the review '
                                'judged it.</p>')
    body = f'<header><h2>Chat</h2></header>{message(msg, err)}'
    if waiting:
        body += (f'<div class="verdict hold"><p>{len(waiting)} proposal(s) wait for your decision. '
                 f'<a href="/proposals">Decide</a></p></div>')
    body += f'<section class="thread" aria-label="Conversation">{thread}<span id="end"></span></section>'
    if v.intact():
        body += form("/chat", field("Your message", "text", kind="textarea", required=True,
                                    attrs='rows="3" maxlength="20000" data-send')
                     + '<div class="actions">' + submit("Send", busy="Writing a reply, then reviewing it. "
                                                        "Local models can take a minute.")
                     + '<span class="hint">Ctrl+Enter sends.</span></div>', csrf, "composer")
    else:
        body += verdict_box("fail", "It will not run right now", "; ".join(
            f"{c.name}: {c.detail}" for c in v.checks if c.ok is not True)) + fix_forms(v, csrf)
    return "Chat", body, "/chat"


def page_settings(v: View, csrf, f=None, results=None, msg="", err="") -> tuple[str, str, str]:
    c = v.charter
    shown = c if f is None else dict(c, mode=f.get("mode", c.get("mode")),
                                     principles=[ln for ln in f.get("principles", "").splitlines() if ln.strip()],
                                     persona=f.get("persona", ""), models=_rows_from_form(f))
    body = ('<header><h2>Settings</h2><p class="lede">Its name and its DRI are fixed at creation. Everything '
            'else you can change here; the change is signed with your passphrase and recorded with your '
            'reason. The constitution itself cannot be changed by anyone.</p></header>' + message(msg, err)
            + kv([("Name", esc(c.get("name"))), ("DRI", esc(c.get("dri")))]))
    inner = (charter_fields(shown, ollama_models(), results)
             + field("Why you are changing it", "reason", (f or {}).get("reason", ""), required=True)
             + passphrase_field()
             + '<div class="actions">' + submit("Check the models", "action", "check", primary=False,
                                                busy="Asking each model to answer...", novalidate=True)
             + submit("Sign and save", "action", "save") + "</div>")
    body += form("/settings", inner, csrf)
    return "Settings", body, "/settings"


def with_decisions(v: View, q, csrf, msg="", err="") -> tuple[str, str, str]:
    title, body = page_proposals(v, q)
    decided = {b.payload["proposal"] for b in v.chain.blocks(kind="decision")}
    waiting = [b for b in v.chain.blocks(kind="proposal") if b.seq not in decided]
    extra = ""
    from . import speak
    for b in waiting:
        dg = speak.shown_digest(v.home, b.seq, b.payload)
        rows = [("It asks", esc(b.payload.get("action"))), ("Why", esc(b.payload.get("why"))),
                ("From", f'<a href="/turn/{esc(b.payload.get("turn"))}">turn {esc(b.payload.get("turn"))}</a>')]
        if dg:
            rows.append(("Parameter digest", f'<span class="hash">{esc(dg)}</span>'))
        extra += ('<section class="panel"><h3>Proposal ' + esc(b.seq) + "</h3>"
                  + kv(rows)
                  + '<p class="hint">Deciding records your answer. The entity has no tools: approving does not '
                    'make it act; it tells it, and the record, that you agreed.</p>'
                  + form("/decide", f'<input type="hidden" name="proposal" value="{b.seq}">'
                         + (f'<input type="hidden" name="digest" value="{esc(dg)}">' if dg else "")
                         + field("Note (optional)", "note") + passphrase_field()
                         + '<div class="actions">' + submit("Approve", "decision", "approve")
                         + submit("Deny", "decision", "deny", primary=False) + "</div>", csrf) + "</section>")
    return title, message(msg, err) + body.replace("</header>", "</header>" + extra, 1), "/proposals"


def with_memory_form(v: View, q, csrf, msg="", err="") -> tuple[str, str, str]:
    title, body = page_memory(v, q)
    add = ('<section class="panel"><h3>Tell it something to remember</h3><p class="hint">Recorded as coming from '
           'you, with full trust, and signed.</p>'
           + form("/remember", field("What it should remember", "text", kind="textarea", required=True,
                                     attrs='rows="2" maxlength="4000"') + passphrase_field()
                  + submit("Remember this"), csrf) + "</section>")
    return title, message(msg, err) + body + add, "/memory"


def with_overview_actions(v: View, q, csrf, msg="", err="") -> tuple[str, str, str]:
    title, body = page_overview(v, q)
    extra = message(msg, err) + fix_forms(v, csrf) if not v.intact() else message(msg, err)
    if v.intact():
        body += ('<section class="panel"><h3>Drift check</h3><p class="hint">Compares recent turns with earlier ones '
                 'and records a report.</p>' + form("/dream", submit("Run a drift check", primary=False), csrf)
                 + "</section>")
    return title, extra + body, "/"


# --------------------------------------------------------------------------- server

class App(Console):
    def __init__(self, root: Path | None = None, home: Path | None = None, port: int = 8766,
                 host: str = "127.0.0.1", token: str | None = None):
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("the app binds loopback only")
        self.root = Path(root) if root else (Path(home).parent if home else default_home())
        self.home = Path(home) if home else (entities(self.root)[0] if len(entities(self.root)) == 1 else None)
        self.token = token or secrets.token_urlsafe(24)
        self.lock = threading.Lock()
        ThreadingHTTPServer.__init__(self, ("127.0.0.1" if host == "localhost" else host, port), AppHandler)
        self.port = self.server_address[1]
        session_keys(self)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/chat?token={self.token}"


class AppHandler(Handler):
    APP = True
    CSP = APP_CSP

    def _html(self, page: str, code=200):
        self._send(code, page.encode("utf-8"))

    def _entity_ok(self) -> bool:
        h = self.server.home
        return bool(h) and (Path(h) / "chain.db").exists()

    def _render(self, fn, *a, **kw):
        v = View(self.server.home)
        try:
            title, body, active = fn(v, *a, **kw)
            self._html(shell(v, active, title, body, self.server.csrf, True))
        finally:
            v.close()

    def before_view(self, p, q) -> bool:
        if p == "/entities":
            self._html(page_entities(self.server))
            return True
        if p == "/setup":
            self._html(page_setup(self.server))
            return True
        if not self._entity_ok():
            self._send(303, b"", extra={"Location": "/entities" if entities(self.server.root) else "/setup"})
            return True
        return False

    def app_page(self, v, p, q):
        msg, err = (q.get("msg") or [""])[0][:300], (q.get("err") or [""])[0][:300]
        t = self.server.csrf
        if p == "/chat":
            return page_chat(v, q, t, msg, err)
        if p == "/settings":
            return page_settings(v, t, msg=msg, err=err)
        if p == "/proposals":
            return with_decisions(v, q, t, msg, err)
        if p == "/memory":
            return with_memory_form(v, q, t, msg, err)
        if p == "/":
            return with_overview_actions(v, q, t, msg, err)
        return None

    def _go(self, where: str, msg: str = "", err: str = ""):
        qs = ("?msg=" + quote(msg)) if msg else (("?err=" + quote(err)) if err else "")
        frag = "#end" if where == "/chat" else ""
        self._send(303, b"", extra={"Location": where + qs + frag})

    def do_POST(self):
        url = urlparse(self.path)
        if not self._gate(url):
            return
        n = body_length(self.headers, 128 * 1024)
        if n is None:
            return self._send(400, b"bad Content-Length", "text/plain; charset=utf-8")
        raw = parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
        f = {k: v[0] for k, v in raw.items()}
        if not secrets.compare_digest(f.get("csrf", ""), self.server.csrf):
            return self._send(403, b"bad form token", "text/plain; charset=utf-8")
        p = url.path.rstrip("/")
        pw = f.pop("passphrase", "")
        try:
            handler = POSTS.get(p)
            if handler is None:
                return self._send(404, b"not found", "text/plain; charset=utf-8")
            return handler(self, f, pw)
        finally:
            pw = None  # noqa: F841  - nothing keeps the passphrase past this request


# Each POST handler: (handler, form, passphrase). The passphrase is passed straight to the signing
# function and never placed in a page, a redirect, a file or a log.

def post_quit(h: AppHandler, f, pw):
    h._html(bare("Closed", "<h2>Closed</h2><p>shi-agent has stopped. You can close this tab.</p>", ""))
    threading.Thread(target=h.server.shutdown, daemon=True).start()


def post_entities(h: AppHandler, f, pw):
    name = f.get("home", "")
    match = [e for e in entities(h.server.root) if e.name == name]
    if not match:
        return h._html(page_entities(h.server, err="No such entity."))
    h.server.home = match[0]
    h._go("/chat")


def post_setup(h: AppHandler, f, pw):
    srv = h.server
    try:
        name = f.get("name", "").strip()
        dri_name = f.get("dri", "").strip()
        if not NAME_RE.match(name):
            raise ValueError("The name must be lowercase letters, digits and dashes, starting with a letter or digit.")
        if not dri_name:
            raise ValueError("Your name is needed: you are the DRI.")
        c = charter_from_form(f, {"name": name, "dri": dri_name})
        if f.get("action") == "check":
            results = {i: check_model(m) for i, m in enumerate(c["models"])}
            ok = all(r[0] for r in results.values())
            return h._html(page_setup(srv, f, results, msg="Every model answered." if ok else "",
                                      err="" if ok else "A model did not answer; see below."))
        if len(pw) < 12:
            raise ValueError("The passphrase must be at least 12 characters.")
        if pw != f.get("passphrase2", ""):
            raise ValueError("The two passphrases differ.")
        home = srv.root / name
        if home.exists() and any(home.iterdir()):
            raise ValueError(f"Something already exists at {home}. Choose another name.")
        with srv.lock:
            fd, tmp = tempfile.mkstemp(suffix=".yaml")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    yaml.safe_dump(c, fh, sort_keys=False, allow_unicode=True)
                gen_mod.genesis(home, Path(tmp), pw)
            finally:
                os.unlink(tmp)
        srv.home = home
        h._go("/chat", msg=f"{name} exists. Its constitution is sealed and you are its DRI.")
    except Exception as exc:
        f.pop("passphrase2", None)
        h._html(page_setup(srv, f, err=friendly(exc)))


def post_chat(h: AppHandler, f, pw):
    text = f.get("text", "").strip()
    if not text:
        return h._go("/chat", err="Write a message first.")
    if not h.server.lock.acquire(blocking=False):
        return h._go("/chat", err="It is still answering your last message.")
    try:
        ent = open_entity(h.server.home)
        try:
            agent.turn(ent, text)
        finally:
            ent.chain.close()
        h._go("/chat")
    except Exception as exc:
        h._go("/chat", err=friendly(exc))
    finally:
        h.server.lock.release()


def _signed(h: AppHandler, where: str, fn, ok_msg: str):
    with h.server.lock:
        try:
            fn()
            h._go(where, msg=ok_msg)
        except Exception as exc:
            h._go(where, err=friendly(exc))


def post_decide(h, f, pw):
    approve = f.get("decision") == "approve"
    try:
        seq = int(f.get("proposal", ""))
    except ValueError:
        return h._go("/proposals", err="Which proposal?")
    _signed(h, "/proposals", lambda: dri.decide(h.server.home, pw, seq, approve, f.get("note", ""),
                                                 seen_digest=f.get("digest") or None),
            f"Proposal {seq} {'approved' if approve else 'denied'} and signed.")


def post_remember(h, f, pw):
    text = f.get("text", "").strip()
    if not text:
        return h._go("/memory", err="Write what it should remember.")
    _signed(h, "/memory", lambda: dri.remember(h.server.home, pw, text), "Remembered and signed.")


def post_nhe_enroll(h, f, pw):
    _signed(h, "/", lambda: dri.nhe_enroll(h.server.home, pw), "Enrolled: it now has an NHE identity.")


def post_resume(h, f, pw):
    _signed(h, "/chat", lambda: dri.resume(h.server.home, pw, f.get("reason", "")), "Resumed.")


def post_sign(h, f, pw):
    what = f.get("what")
    if what not in ("code", "charter"):
        return h._go("/", err="Sign what?")
    _signed(h, "/chat", lambda: dri.amend(h.server.home, pw, f.get("reason", ""), code=what == "code",
                                          charter=what == "charter"), "Signed. It will run again.")


def post_dream(h, f, pw):
    def run():
        ent = open_entity(h.server.home)
        try:
            dream_mod.dream(ent)
        finally:
            ent.chain.close()
    _signed(h, "/", run, "Drift check recorded.")


def post_halt(h, f, pw):
    reason = f.get("reason", "").strip()
    if not reason:
        return h._go("/halt", err="A halt needs a reason.")
    home = Path(h.server.home)
    with h.server.lock:
        try:
            fd = os.open(home / HALT_REQUEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"reason": reason[:500],
                           "requested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, fh)
        except FileExistsError:
            pass
        try:
            ent = open_entity(home)  # the entity signs the halt now, with its own key
            ent.chain.close()
        except Halt:
            pass
    h._go("/chat", msg="Halted. It signed the halt itself and will not answer until you resume it.")


def post_settings(h: AppHandler, f, pw):
    home = Path(h.server.home)
    v = View(home)
    base = dict(v.charter)
    v.close()
    try:
        new = charter_from_form(f, base)
        if f.get("action") == "check":
            results = {i: check_model(m) for i, m in enumerate(new["models"])}
            ok = all(r[0] for r in results.values())
            return h._render(page_settings, h.server.csrf, f, results,
                             msg="Every model answered." if ok else "", err="" if ok else "A model did not answer.")
        if charter_hash(new) == charter_hash(load_charter(home / "charter.yaml")):
            return h._render(page_settings, h.server.csrf, f, err="Nothing changed.")
        if not f.get("reason", "").strip():
            raise ValueError("Say why you are changing it.")
        with h.server.lock:
            chain, _key = dri._open(home, pw)  # check the passphrase before touching the file
            chain.close()
            path = home / "charter.yaml"
            before = path.read_bytes()
            try:
                path.write_text(yaml.safe_dump(new, sort_keys=False, allow_unicode=True), encoding="utf-8")
                dri.amend(home, pw, f["reason"].strip(), charter=True)
            except Exception:
                path.write_bytes(before)
                raise
        h._go("/settings", msg="Saved and signed.")
    except Exception as exc:
        h._render(page_settings, h.server.csrf, f, err=friendly(exc))


POSTS = {"/quit": post_quit, "/entities": post_entities, "/setup": post_setup, "/chat": post_chat,
         "/decide": post_decide, "/remember": post_remember, "/resume": post_resume, "/sign": post_sign,
         "/nhe-enroll": post_nhe_enroll,
         "/dream": post_dream, "/halt": post_halt, "/settings": post_settings}


def serve(root: Path | None = None, home: Path | None = None, port: int = 8766, open_browser: bool = True) -> None:
    srv = App(root, home, port)
    if sys.stdout:
        print(f"shi-agent is open at {srv.url}\n(this computer only; close it from the page or with Ctrl+C)",
              flush=True)
    if open_browser:
        threading.Timer(0.5, webbrowser.open, (srv.url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def main() -> None:
    """The `shi-agent-app` launcher: opens the app in the browser, with no terminal needed."""
    import argparse
    ap = argparse.ArgumentParser(prog="shi-agent-app")
    ap.add_argument("--home")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    serve(home=Path(a.home) if a.home else None, port=a.port, open_browser=not a.no_browser)
