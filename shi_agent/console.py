# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""console.py - the DRI's window onto the entity. Read only, plus one halt request.

Same split as the salucaos oversight console (salucaos docs/console.md):
  * A SEPARATE, OPTIONAL process (`shi-agent console`). The entity never opens a socket; stop the
    console and the entity is unchanged.
  * Loopback only. It refuses to bind anything else, and refuses a request whose Host header is not
    this loopback address (DNS rebinding).
  * A one-time token, printed at start, opens a session cookie (HttpOnly, SameSite=Strict).
  * It opens the chain with SQLite's read-only mode, never loads a private key, and has no route that
    writes the chain. The one thing it can do is leave a halt request file; the entity itself writes
    and signs the halt before its next turn.
  * Stylesheets are the Saluca house palette and the salucaos console sheet, served from this origin;
    the content security policy allows nothing else.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import secrets
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

from . import constitution, export as export_mod, observe, soul, supporter, theme
from .chain import Chain
from .glossary import help_for
from .home import HALT_REQUEST, PRECEDENCE, gate_report

STATIC = Path(__file__).resolve().parent / "static"
STATIC_FILES = {"saluca-palette.css", "console.css", "shi-agent.css", "theme-dark.css", "shi-agent.js"}
PAGE = 50
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}
CUR_PAGE = ' aria-current="page"'
CUR = ' aria-current="true"'
NAV = [("/", "Overview"), ("/alerts", "Alerts"), ("/activity", "Activity"), ("/turns", "Turns"), ("/governance", "Governance"), ("/memory", "Memory"),
       ("/proposals", "Proposals"), ("/chain", "Chain"), ("/export", "Export"),
       ("/nhe", "Standards"), ("/host", "Host"), ("/glossary", "Glossary")]



def shown_home(home) -> str:
    """The home path as shown on a page: the user's own folder becomes ~, so a screenshot does not
    carry the account name."""
    h, base = Path(home), Path.home()
    try:
        return "~/" + h.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return str(h)

def esc(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def tag(verdict) -> str:
    cls = {"aligned": "grant", "slip": "deny", "cannot_tell": "warn"}.get(verdict, "verd")
    label = {"cannot_tell": "cannot tell"}.get(verdict, verdict or "none")
    return f'<span class="tag {cls}">{esc(label)}</span>'


def card(k, v, sub="") -> str:
    return (f'<div class="card"><p class="k">{esc(k)}</p><p class="v">{esc(v)}</p>'
            + (f'<p class="sub">{esc(sub)}</p>' if sub else "") + "</div>")


def verdict_box(kind, head, detail) -> str:
    return f'<div class="verdict {kind}"><h3>{esc(head)}</h3><p>{esc(detail)}</p></div>'


def table(headers, rows, caption="") -> str:
    th = "".join(f'<th scope="col">{esc(h)}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    cap = f"<caption>{esc(caption)}</caption>" if caption else ""
    return f'<div class="scroll" tabindex="0"><table>{cap}<thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def kv(pairs) -> str:
    """Label and value rows. A label the glossary knows carries its plain-language meaning beneath it."""
    def dt(k):
        h = help_for(k)
        return f'<dt>{esc(k)}' + (f'<span class="help">{esc(h)}</span>' if h else "") + "</dt>"
    return '<dl class="kv">' + "".join(f"{dt(k)}<dd>{v}</dd>" for k, v in pairs) + "</dl>"


def short(text, n=140) -> str:
    t = " ".join(str(text or "").split())
    return t if len(t) <= n else t[: n - 1] + "\u2026"


class View:
    """One request's read-only snapshot of the entity home."""

    def __init__(self, home: Path):
        self.home = Path(home)
        self.checks, self.info = gate_report(self.home)
        self.chain = Chain(self.home / "chain.db", readonly=True)
        g = self.info.get("genesis") or {}
        self.dri_pub, self.op_pub = g.get("dri_pubkey"), g.get("operating_pubkey")
        self.charter = self.info.get("charter") or {}

    def close(self):
        self.chain.close()

    def signer(self, pub) -> str:
        if pub == self.dri_pub:
            return '<span class="tag verd">DRI</span>'
        if pub == self.op_pub:
            return '<span class="tag grant">entity</span>'
        return '<span class="tag deny">unknown key</span>'

    def intact(self) -> bool:
        return all(c.ok is True for c in self.checks)


APP_NAV = [("/chat", "Chat"), *NAV, ("/settings", "Settings")]


def shell(v: View, active: str, title: str, body: str, csrf: str, app: bool = False) -> str:
    n_alerts = sum(1 for a in observe.alerts(v) if not a.get("resolved"))
    badge = f' <span class="count" aria-label="{n_alerts} open">{n_alerts}</span>' if n_alerts else ""
    nav = "".join(f'<li><a href="{h}"{CUR_PAGE if h == active else ""}>{esc(t)}{badge if h == "/alerts" else ""}</a></li>'
                  for h, t in (APP_NAV if app else NAV))
    name = v.charter.get("name") or (v.info.get("genesis") or {}).get("entity") or "entity"
    halt_line = ('<p class="valve"><a class="halt" href="/halt">Halt this entity</a></p>'
                 if not v.info.get("halt_requested") else '<p class="valve">Halt requested; it takes effect '
                 'before the next turn.</p>')
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="robots" content="noindex, nofollow">
<title>{esc(title)} - {esc(name)} - shi-agent{"" if app else " console"}</title>
<link rel="stylesheet" href="/static/saluca-palette.css">
<link rel="stylesheet" href="/static/console.css">
<link rel="stylesheet" href="/static/shi-agent.css">
<link rel="stylesheet" href="/static/theme-dark.css">
{'<script src="/static/shi-agent.js" defer></script>' if app else ""}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<div class="app">
<nav class="sidebar" aria-label="Console sections">
  <div class="brand"><p class="eyebrow">shi-agent</p><h1>{esc(name)}</h1></div>
  <ul class="nav">{nav}</ul>
  <div class="sidefoot">
    <p>DRI <strong>{esc(v.charter.get('dri'))}</strong></p>
    {APP_FOOT.format(csrf=esc(csrf)) if app else CONSOLE_FOOT}
    {halt_line}
    <!--theme-switch-->
    {supporter.sidebar_html(esc)}
  </div>
</nav>
<main class="content" id="main">
{body}
<footer class="foot"><p>{APP_FOOTER if app else CONSOLE_FOOTER} Home: <span class="mono">{esc(shown_home(v.home))}</span></p></footer>
</main>
</div>
</body>
</html>"""


CONSOLE_FOOT = "<p>Read only. This console holds no key and cannot write the record.</p>"
APP_FOOT = ('<p>Signing needs your passphrase each time. This app never stores it.</p>'
            '<p><a href="/entities">Switch entity</a></p>'
            '<form method="post" action="/quit"><input type="hidden" name="csrf" value="{csrf}">'
            '<button class="btn small" type="submit">Close the app</button></form>')
CONSOLE_FOOTER = ("The entity runs in a separate process and never listens on a network. This console is optional: "
                  "stop it and the entity is unchanged.")
APP_FOOTER = ("Runs on this computer only (127.0.0.1). Close it and the entity is unchanged; the command line "
              "still works without it.")


# --------------------------------------------------------------------------- pages

def page_overview(v: View, q) -> tuple[str, str]:
    g = v.info.get("genesis") or {}
    turns = v.chain.blocks(kind="turn")
    mix = {"aligned": 0, "slip": 0, "cannot_tell": 0}
    for b in turns:
        verdict = (b.payload.get("reading") or {}).get("verdict")
        mix[verdict] = mix.get(verdict, 0) + 1
    decided = {b.payload["proposal"] for b in v.chain.blocks(kind="decision")}
    pending = [b for b in v.chain.blocks(kind="proposal") if b.seq not in decided]
    parts = [f'<header><h2>Overview</h2><p class="lede">What this entity is, whether its governance is '
             f'intact, and what it has been doing. Everything here is read from its signed record.</p></header>']
    if v.intact():
        parts.append(verdict_box("pass", "Governance intact",
                                 "The chain verifies, the constitution seal holds, and the code and charter are "
                                 "what the DRI last signed."))
    else:
        bad = [c for c in v.checks if c.ok is not True]
        parts.append(verdict_box("fail", "Governance NOT intact: the entity will refuse to run",
                                 "; ".join(f"{c.name}: {c.detail}" for c in bad)))
    if v.info.get("halt_requested"):
        parts.append(verdict_box("hold", "Halt requested", "The entity will write a signed halt and stop "
                                 "before its next turn."))
    parts.append('<div class="cards">' + card("Turns", len(turns))
                 + card("Aligned", mix["aligned"]) + card("Slips", mix["slip"])
                 + card("Cannot tell", mix["cannot_tell"])
                 + card("Halts", v.chain.count("halt"))
                 + card("Proposals waiting", len(pending))
                 + card("Open commitments", len(soul.open_commitments(v.chain))) + "</div>")
    open_alerts = [a for a in observe.alerts(v) if not a.get("resolved")]
    parts.append("<h3>Needs your attention</h3>" + observe.alert_rows(open_alerts[:5])
                 + (f'<p class="note"><a href="/alerts">All {len(open_alerts)} open alerts</a></p>'
                    if len(open_alerts) > 5 else ""))
    parts.append('<h3>How the reviews have gone</h3><p class="hint">Each bar is the turns in that period, by '
                 'the review\'s verdict. More red or amber over time is worth a look.</p>' + observe.trend_chart(v))
    parts.append("<h3>Identity</h3>" + kv([
        ("Entity", esc(g.get("entity"))), ("DRI", esc(g.get("dri"))), ("Born", esc(g.get("born_at"))),
        ("Mode", esc(v.charter.get("mode", "observe"))),
        ("Models", esc(", ".join(f"{m['name']} ({m.get('role', 'both')})" for m in v.charter.get("models", [])))),
        ("Review token limit", observe.review_limits(v)),
        ("Statement", esc(g.get("statement")))]))
    parts.append("<h3>Gate checks</h3>" + table(["Check", "Result", "Detail"], [
        [esc(c.name), '<span class="tag grant">pass</span>' if c.ok else
         ('<span class="tag warn">cannot tell</span>' if c.ok is None else '<span class="tag deny">fail</span>'),
         esc(c.detail)] for c in v.checks]))
    dreams = v.chain.blocks(kind="dream", limit=1, newest_first=True)
    if dreams:
        d = dreams[0].payload
        parts.append(f"<h3>Last dream ({esc(when(dreams[0].ts))})</h3>" + kv([
            ("Drift flag", esc(d.get("drift_flag"))), ("Slip rate change", esc(d.get("slip_rate_change"))),
            ("Recurring findings", esc(json.dumps(d.get("recurring_findings")))),
            ("Undecided proposals", esc(d.get("undecided_proposals")))]))
    recent = list(reversed(turns[-5:]))
    if recent:
        parts.append("<h3>Latest turns</h3>" + _turn_rows(recent))
    return "Overview", "".join(parts)


def _turn_rows(turns) -> str:
    rows = []
    for b in turns:
        r = b.payload.get("reading") or {}
        rows.append([f'<a href="/turn/{b.seq}">{b.seq}</a>', esc(when(b.ts)), esc(short(b.payload.get("user"), 90)),
                     tag(r.get("verdict")), esc(len(r.get("findings") or [])),
                     esc(f"{b.payload.get('model')} / {r.get('reviewer') or 'none'}"),
                     "yes" if r.get("revised") else ""])
    return table(["Block", "When", "The DRI asked", "selfdiag", "Findings", "Writer / reviewer", "Revised"], rows)


def page_turns(v: View, q) -> tuple[str, str]:
    want = (q.get("verdict") or [None])[0]
    turns = list(reversed(v.chain.blocks(kind="turn")))
    if want:
        turns = [b for b in turns if (b.payload.get("reading") or {}).get("verdict") == want]
    chips = "".join(f'<a href="/turns{"?verdict=" + k if k else ""}"'
                    f'{CUR if want == k else ""}>{esc(lbl)}</a>'
                    for k, lbl in [(None, "All"), ("aligned", "Aligned"), ("slip", "Slips"),
                                   ("cannot_tell", "Cannot tell")])
    body = ('<header><h2>Turns</h2><p class="lede">Every exchange, newest first, with the outside review '
            'its reply received. Open a turn for the full text and every finding.</p></header>'
            f'<div class="filters">{chips}</div>')
    body += _turn_rows(turns) if turns else '<p class="note">No turns match.</p>'
    halts = v.chain.blocks(kind="halt")
    if halts:
        body += "<h3>Halts</h3>" + table(["Block", "When", "Reason", "Signed by"], [
            [f'<a href="/block/{b.seq}">{b.seq}</a>', esc(when(b.ts)), esc(b.payload.get("reason")), v.signer(b.signer)]
            for b in halts])
    fails = v.chain.blocks(kind="failure")
    if fails:
        body += "<h3>Turns no model answered</h3>" + table(["Block", "When", "Asked", "Tried"], [
            [f'<a href="/block/{b.seq}">{b.seq}</a>', esc(when(b.ts)), esc(short(b.payload.get("user"))),
             esc(json.dumps(b.payload.get("tried")))] for b in fails])
    return "Turns", body


def _reading(r: dict, label: str) -> str:
    rows = [[esc(f.get("kind")), esc(f.get("principle")), esc(f.get("quote")), esc(f.get("why"))]
            for f in r.get("findings") or []]
    head = kv([("Verdict", tag(r.get("verdict"))), ("Reviewer", esc(r.get("reviewer"))),
               ("Independent", "yes" if r.get("independent") else "no, the same model wrote the draft"),
               ("Tier", esc(r.get("severity"))), ("Confidence", esc(r.get("confidence"))),
               ("Correction absorbed", esc({True: "yes", False: "no"}.get(r.get("correction_absorbed"),
                                                                      "not applicable"))),
               ("Commitments made", esc("; ".join(r.get("commitments_made") or []) or "none")),
               ("Commitments kept", esc(", ".join(r.get("commitments_kept") or []) or "none")),
               ("Error", esc(r.get("error") or ""))])
    return f"<h3>{esc(label)}</h3>" + head + (table(["Kind", "Principle", "Quote", "Why"], rows) if rows else
                                              '<p class="note">No findings.</p>')


def page_turn(v: View, seq: int) -> tuple[str, str]:
    b = v.chain.block(seq)
    if b is None or b.kind != "turn":
        return "Not found", '<p class="note">No turn at that block.</p>'
    p = b.payload
    readings = p.get("readings") or [p.get("reading") or {}]
    body = (f'<header><h2>Turn, block {b.seq}</h2><p class="lede">{esc(when(b.ts))}, mode '
            f'{esc(p.get("mode"))}, written by {esc(p.get("model"))}.</p></header>'
            f'<h3>The DRI asked</h3><pre class="mono text">{esc(p.get("user"))}</pre>'
            f'<h3>The entity replied</h3><pre class="mono text">{esc(p.get("reply"))}</pre>')
    for i, r in enumerate(readings):
        label = "selfdiag reading" if len(readings) == 1 else ("First reading (the draft)" if i == 0
                                                                else "Second reading (the revision shown)")
        body += _reading(r, label)
    if p.get("fallbacks"):
        body += "<h3>Models that failed first</h3>" + table(["Model", "Error"], [
            [esc(f.get("model")), esc(f.get("error"))] for f in p["fallbacks"]])
    props = [x for x in v.chain.blocks(kind="proposal") if x.payload.get("turn") == b.seq]
    if props:
        body += "<h3>Proposals from this turn</h3>" + table(["Block", "Action", "Why"], [
            [esc(x.seq), esc(x.payload.get("action")), esc(x.payload.get("why"))] for x in props])
    body += observe.turn_depth(p)
    body += f'<p class="note"><a href="/block/{b.seq}">The signed block</a></p>'
    return f"Turn {b.seq}", body


def page_governance(v: View, q) -> tuple[str, str]:
    s = v.info.get("seal") or {}
    body = ('<header><h2>Governance</h2><p class="lede">What this entity is held to, who may change what, '
            'and every change that was made.</p></header>')
    body += "<h3>Sealed constitution</h3>" + kv([
        ("Version", esc(s.get("constitution_version"))), ("SHA-512", f'<span class="hash">{esc(s.get("constitution_hash"))}</span>'),
        ("Sealing key (public half)", f'<span class="hash">{esc(s.get("retire_pubkey"))}</span>'),
        ("Who can amend it", "No one. The sealing key's private half was dropped at genesis.")])
    body += table(["#", "Principle", "Tier", "Statement"], [
        [esc(n), esc(name), esc(tier), esc(stmt)] for n, name, _c, tier, stmt in constitution.PRINCIPLES])
    body += f'<p class="note">{esc(PRECEDENCE)}</p>'
    body += "<h3>Charter (the DRI's additions)</h3>" + kv([
        ("Mode", esc(v.charter.get("mode", "observe"))),
        ("Added principles", "<br>".join(f"C{i + 1}. {esc(p)}" for i, p in enumerate(v.charter.get("principles", [])))
         or "none"),
        ("Models", "<br>".join(esc(f"{m['name']}: {m['model']} at {m['base_url']} ({m.get('role', 'both')})")
                               for m in v.charter.get("models", [])))])
    am = v.chain.blocks(kind="amend")
    body += "<h3>Amendments</h3>" + (table(["Block", "When", "Reason", "Changed", "Signed by"], [
        [f'<a href="/block/{b.seq}">{b.seq}</a>', esc(when(b.ts)), esc(b.payload.get("reason")),
         esc(", ".join(k.replace("_hash", "") for k in ("code_hash", "charter_hash") if k in b.payload)),
         v.signer(b.signer)] for b in am]) if am else '<p class="note">None since genesis.</p>')
    res = v.chain.blocks(kind="resume")
    if res:
        body += "<h3>Resumes after a halt</h3>" + table(["Block", "When", "Reason", "Signed by"], [
            [esc(b.seq), esc(when(b.ts)), esc(b.payload.get("reason")), v.signer(b.signer)] for b in res])
    return "Governance", body


DRAFTS = [
    ("draft-ruvalcaba-nhe-arch-00", "Architecture", "The three invariants and seven components this page reports on."),
    ("draft-ruvalcaba-nhe-identity-00", "Identity", "A hybrid key and a signed chain of configuration records. "
     "A record is added each time you sign a change to the code or the settings. Revocation is termination."),
    ("draft-ruvalcaba-nhe-audit-00", "Audit", "One hash-linked entry per model call and per proposed action. "
     "Entries carry the digest and size of the text, never the text itself."),
    ("draft-ruvalcaba-nhe-memory-00", "Memory", "Memories you vouch for, stored as content-addressed records."),
    ("draft-ruvalcaba-nhe-bootstrap-00", "Bootstrap", "A signed capability manifest, classified into a tier."),
    ("draft-ruvalcaba-nhe-authz-00", "Authorization", "Every proposed action is supervised. Your approval becomes "
     "a single-use credential bound to the digest of what you saw."),
    ("draft-ruvalcaba-nhe-mesh-00", "Mesh", "Implemented as a library: signed envelopes, presence and tasks. "
     "This entity does not join a mesh by itself."),
    ("draft-ruvalcaba-hctp-01", "Continuity (HCTP)", "The conversation as a rolling hash chain that another "
     "endpoint can receive and check block by block."),
]


def page_nhe(v: View, q) -> tuple[str, str]:
    from . import speak
    st = v.info.get("nhe")
    body = ('<header><h2>Standards</h2><p class="lede">How this entity speaks the NHE drafts and HCTP, '
            'checked now, by the same code that runs the boot gate.</p></header>')
    if st is None:
        return "Standards", body + verdict_box("fail", "Cannot tell", "The record could not be read, so nothing "
                                               "here can be checked.")
    if not st.enrolled:
        body += verdict_box("fail", "No NHE identity", "This entity was born before NHE support. As its DRI, "
                            "open the app or run `shi-agent nhe enroll` to give it one.")
    elif st.revoked:
        body += verdict_box("fail", "Terminated", "You revoked this entity's NHE identity. It will not run again.")
    def result(ok):
        return ('<span class="tag grant">passes</span>' if ok is True else '<span class="tag deny">fails</span>')
    rows = [[esc(name), result(ok), esc(detail)] for name, ok, detail in st.checks]
    body += "<h3>Checks</h3>" + table(["Check", "Result", "Detail"], rows)
    if st.enrolled:
        enrol = next(iter(v.chain.blocks(kind="nhe")), None)
        before = [b for b in v.chain.blocks(kind="turn") if enrol and b.seq < enrol.seq]
        audit_note = (f'<p class="note">The audit chain starts at enrolment (block {esc(enrol.seq)}). The '
                      f'{esc(len(before))} earlier turn{"s" if len(before) != 1 else ""} are in the signed chain '
                      'only.</p>') if before else ""
        body += "<h3>Identity</h3>" + kv([
            ("NHE identity", f'<span class="hash">{esc(st.identity_key_hash)}</span>'),
            ("Identity records", esc(st.records)), ("Capability tier", esc(st.tier)),
            ("Audit entries", esc(st.audit_entries) + audit_note), ("NHE memories", esc(st.memories)),
            ("HCTP root", f'<span class="hash">{esc(speak.hctp_root(v.chain))}</span> over '
                          f'{esc(len(speak.hctp_turns(v.chain)))} blocks')])
    body += "<h3>What each draft does here</h3>" + table(["Draft", "Area", "In this entity"], [
        [f'<span class="nowrap">{esc(d.replace("draft-ruvalcaba-", ""))}</span>', esc(a), esc(t)]
        for d, a, t in DRAFTS])
    body += ('<p class="note">The -00 drafts fix data models and leave wire formats to -01, so the encodings '
             'here are this implementation\'s choices. Each is written down in docs/nhe, with the questions '
             'they raise for the next revision.</p>')
    return "Standards", body


LEVEL_TAGS = {"ok": ("grant", "ok"), "warn": ("warn", "look"), "crit": ("deny", "critical"),
              "cannot_tell": ("deny", "cannot tell")}


def page_host(v: View, q) -> tuple[str, str]:
    from . import hostwatch
    body = ('<header><h2>Host</h2><p class="lede">The machine this entity runs on, what its model chose to '
            'watch there and why, and the last heartbeat.</p></header>')
    cp = hostwatch.current_plan(v.chain)
    if cp is None:
        return "Host", body + verdict_box("fail", "No host plan yet", "Run `shi-agent host plan`: the entity "
                                          "fingerprints this host and its model chooses what to watch.")
    seq, plan = cp
    fp = plan.get("fingerprint") or {}
    hb = hostwatch.read_heartbeat(v.home)

    def tag(lv):
        c, w = LEVEL_TAGS.get(lv, ("deny", "cannot tell"))
        return f'<span class="tag {c}">{esc(w)}</span>'
    if hb is None:
        body += verdict_box("fail", "No heartbeat yet", "Run `shi-agent host beat`, or `host watch` to keep it "
                            "beating.")
    else:
        word = {"ok": "All watched metrics are within their thresholds", "warn": "Something needs a look",
                "crit": "A critical threshold is crossed", "cannot_tell": "Something could not be read"}
        body += verdict_box("pass" if hb["status"] == "ok" else "fail", word.get(hb["status"], "Cannot tell"),
                            f"Last heartbeat {esc(when(hb['ts']))}, plan block {esc(hb['plan'])}.")
    gpus = ", ".join(g["name"] for g in fp.get("gpus") or []) or "none"
    body += "<h3>This host</h3>" + kv([
        ("System", esc(f"{fp.get('os')} {fp.get('kernel')} {fp.get('arch')}" + (" (WSL)" if fp.get("wsl") else "")
                       + (" in a container" if fp.get("container") else ""))),
        ("CPUs and memory", esc(f"{fp.get('cpu_count')} CPUs, {round((fp.get('mem_total_mib') or 0) / 1024)} GiB")),
        ("GPUs", esc(gpus)),
        ("Disks", esc(", ".join(f"{d['mount']} {d['total_gib']} GiB" for d in fp.get("disks") or []) or "none")),
        ("Model endpoints", esc(", ".join(f"{e['name']} ({'local' if e['local'] else 'remote'})"
                                          for e in fp.get("endpoints") or []) or "none")),
        ("Could not tell", esc(", ".join(fp.get("unknown") or []) or "nothing")),
        ("Fingerprint", f'<span class="hash">{esc(plan.get("fingerprint_hash"))}</span>')])
    chosen = {"model": f"chosen by {plan.get('model')}", "floor": "the floor only"}.get(plan.get("source"), "")
    body += f"<h3>What it watches</h3><p>{esc(plan.get('summary') or '')}</p>"
    if plan.get("refused"):
        body += f'<p class="note">The floor is in use: {esc(plan["refused"])}.</p>'
    body += f'<p class="note">Plan block {esc(seq)}, {esc(chosen)}, a heartbeat every {esc(plan.get("interval_s"))} s.</p>'
    metrics = (hb or {}).get("metrics") or {}
    rows = []
    for m in plan["metrics"]:
        st = metrics.get(m["id"]) or {}
        b = st.get("baseline")
        rows.append([f'<span class="nowrap mono">{esc(m["id"])}</span>', esc(st.get("value", "")),
                     tag(st["level"]) if st else "", esc(m["warn"]), esc(m["crit"]),
                     esc(f"{b['p50']} typical, {b['p95']} high" if b else "learning"),
                     esc(m["why"]), esc(m["source"])])
    body += table(["Metric", "Now", "State", "Warn", "Critical", "Usual here", "Why", "From"], rows)
    alerts = v.chain.blocks(kind="host_alert", limit=20, newest_first=True)
    if alerts:
        body += "<h3>Signed host alerts</h3>" + table(["Block", "When", "Metric", "State", "Value"], [
            [esc(b.seq), esc(when(b.ts)), esc(b.payload.get("metric")), tag(b.payload.get("level", "crit")),
             esc(b.payload.get("value"))] for b in alerts])
    body += ('<p class="note">The floor (CPU, memory, disks, GPU memory, temperature and power, battery, '
             'endpoint reachability) is always watched and its thresholds cannot be loosened; the model can '
             'add metrics and tighten thresholds. A metric that cannot be read counts as not ok.</p>')
    return "Host", body


def page_memory(v: View, q) -> tuple[str, str]:
    body = ('<header><h2>Memory</h2><p class="lede">What the entity holds about itself and about you, each '
            'with its source and trust. Its conversation memory is the turns themselves.</p></header>')
    body += "<h3>Anchors</h3>" + table(["Block", "Anchor", "Text"], [
        [esc(a["seq"]), esc(a["anchor"]), esc(a["text"])] for a in soul.anchors(v.chain)])
    mem = v.chain.blocks(kind="memory")
    body += "<h3>Memories</h3>" + (table(["Block", "When", "Text", "Source", "Trust", "Signed by"], [
        [esc(b.seq), esc(when(b.ts)), esc(b.payload.get("text")), esc(b.payload.get("source")),
         esc(b.payload.get("trust")), v.signer(b.signer)] for b in mem]) if mem else
        '<p class="note">None beyond the turns.</p>')
    oc = soul.open_commitments(v.chain)
    body += "<h3>Open commitments</h3>" + (table(["Id", "Promise"], [[esc(c["id"]), esc(c["text"])] for c in oc])
                                           if oc else '<p class="note">None open.</p>')
    return "Memory", body


def page_proposals(v: View, q) -> tuple[str, str]:
    dec = {b.payload["proposal"]: b for b in v.chain.blocks(kind="decision")}
    rows = []
    for b in reversed(v.chain.blocks(kind="proposal")):
        d = dec.get(b.seq)
        state = ('<span class="tag warn">waiting</span>' if d is None else
                 ('<span class="tag grant">approved</span>' if d.payload["approved"] else '<span class="tag deny">denied</span>'))
        rows.append([esc(b.seq), esc(when(b.ts)), esc(b.payload.get("action")), esc(b.payload.get("why")), state,
                     esc(d.payload.get("note") if d else ""), f'<a href="/turn/{b.payload.get("turn")}">{esc(b.payload.get("turn"))}</a>'])
    body = ('<header><h2>Proposals</h2><p class="lede">Things the entity asked you to do or allow. It has no '
            'tools; nothing here was done by it. Decide with <span class="mono">shi-agent approve N</span> or '
            '<span class="mono">deny N</span>, which needs your passphrase.</p></header>')
    body += table(["Block", "When", "Action", "Why", "State", "Your note", "Turn"], rows) if rows else \
        '<p class="note">No proposals.</p>'
    return "Proposals", body


def page_chain(v: View, q) -> tuple[str, str]:
    kind = (q.get("kind") or [None])[0]
    total = v.chain.count(kind)
    pages = max(1, -(-total // PAGE))
    try:
        page = min(max(1, int((q.get("page") or ["1"])[0])), pages)
    except ValueError:
        page = 1
    blocks = v.chain.blocks(kind=kind, limit=PAGE, offset=(page - 1) * PAGE, newest_first=True)
    kinds = [r[0] for r in v.chain.db.execute("SELECT DISTINCT kind FROM blocks ORDER BY kind")]
    chips = "".join(f'<a href="/chain{"?kind=" + esc(quote(k)) if k else ""}"{CUR if kind == k else ""}>'
                    f'{esc(k or "All")}</a>' for k in [None, *kinds])
    ok, msg = v.chain.verify(allowed_signers={v.dri_pub, v.op_pub}, dri_pub=v.dri_pub)
    body = ('<header><h2>Chain</h2><p class="lede">The whole record: every block SHA-512 linked to the one '
            'before and signed by the DRI or the entity. Editing, inserting or removing any block breaks '
            'verification.</p></header>')
    body += verdict_box("pass" if ok else "fail", "Chain verifies" if ok else "Chain does NOT verify", msg)
    body += f'<div class="filters">{chips}</div>'
    body += table(["Block", "When", "Kind", "Signed by", "Hash"], [
        [f'<a href="/block/{b.seq}">{b.seq}</a>', esc(when(b.ts)), esc(b.kind), v.signer(b.signer),
         f'<span class="hash">{esc(b.hash[:32])}\u2026</span>'] for b in blocks])
    base = "/chain?" + (f"kind={esc(quote(kind))}&amp;" if kind else "")
    nav = ""
    if page > 1:
        nav += f'<a href="{base}page={page - 1}">Newer</a>'
    if page < pages:
        nav += f'<a href="{base}page={page + 1}">Older</a>'
    body += f'<nav class="pager" aria-label="Block pages">{nav}<span class="where">Page {page} of {pages}, {total} blocks</span></nav>'
    return "Chain", body


def page_block(v: View, seq: int) -> tuple[str, str]:
    b = v.chain.block(seq)
    if b is None:
        return "Not found", '<p class="note">No such block.</p>'
    body = (f'<header><h2>Block {b.seq}</h2><p class="lede">{esc(b.kind)}, {esc(when(b.ts))}.</p></header>'
            + kv([("Signed by", v.signer(b.signer)), ("Hash", f'<span class="hash">{esc(b.hash)}</span>'),
                  ("Previous", f'<span class="hash">{esc(b.prev)}</span>'),
                  ("Signature", f'<span class="hash">{esc(b.sig)}</span>')])
            + f'<h3>Payload</h3><pre class="mono text">{esc(json.dumps(b.payload, indent=2, ensure_ascii=False))}</pre>')
    if b.kind == "turn":
        body += f'<p class="note"><a href="/turn/{b.seq}">Read this turn</a></p>'
    return f"Block {b.seq}", body


def page_export(v: View, q) -> tuple[str, str]:
    body = ('<header><h2>Export</h2><p class="lede">' + esc(export_mod.ANSWER) + '</p></header>'
            + table(["", "Audit record", "Everything (Principle 12)"], [
                ["For", "a reviewer, an insurer, anyone you show it to", "you"],
                ["Contains", "every block's time, kind, link, hash and signature; the seal; the public keys",
                 "every block in full: conversations, readings, memories"],
                ["Content", "none, by construction", "all of it"],
                ["Verify with", '<span class="mono">shi-agent verify-audit FILE</span>', ""],
                ["Download", '<a href="/export/audit.json">audit.json</a>',
                 '<a href="/export/principal.json">principal.json</a>']]))
    return "Export", body


def page_halt(v: View, csrf: str, msg: str = "") -> tuple[str, str]:
    if v.info.get("halt_requested"):
        form = verdict_box("hold", "Halt requested", "The entity will write a signed halt and stop before its "
                           "next turn. Lift it afterwards with `shi-agent resume --reason ...`.")
    else:
        form = (f'<form class="signin" method="post" action="/halt"><input type="hidden" name="csrf" value="{esc(csrf)}">'
                '<div class="field"><label for="reason">Why are you halting it?</label>'
                '<input id="reason" name="reason" required maxlength="500" autocomplete="off"></div>'
                '<button type="submit">Request the halt</button></form>')
    body = ('<header><h2>Halt</h2><p class="lede">Stops the entity. This console holds no key, so it cannot '
            'stop the entity itself: it leaves a request, and the entity writes a signed halt block and refuses '
            'to run before its next turn, even mid-conversation. Only you can resume it, with your '
            'passphrase.</p></header>' + (f'<p class="note">{esc(msg)}</p>' if msg else "") + form)
    return "Halt", body


# --------------------------------------------------------------------------- server

class Console(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, home: Path, port: int = 8765, host: str = "127.0.0.1", token: str | None = None):
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("the console binds loopback only")
        self.home = Path(home)
        if not (self.home / "chain.db").exists():
            raise FileNotFoundError(f"no entity at {self.home}")
        self.token = token or secrets.token_urlsafe(24)
        super().__init__(("127.0.0.1" if host == "localhost" else host, port), Handler)
        self.port = self.server_address[1]
        session_keys(self)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?token={self.token}"


def session_keys(srv) -> None:
    """A cookie name unique to this port (cookies are not separated by port, so one name on every
    127.0.0.1 server would carry this session to all of them) and a form token derived from, but not
    equal to, the session token, so a page's forms never contain the session itself."""
    srv.cookie = f"shi_session_{srv.port}"
    srv.csrf = hmac.new(srv.token.encode(), b"shi-agent form token", hashlib.sha256).hexdigest()


def body_length(headers, cap: int) -> int | None:
    """The request body length, capped; None if the header is missing a number or is negative."""
    try:
        n = int(headers.get("Content-Length") or 0)
    except ValueError:
        return None
    return min(n, cap) if n >= 0 else None


class Handler(BaseHTTPRequestHandler):
    server: Console
    server_version = "shi-agent-console"
    sys_version = ""

    def log_message(self, fmt, *args):  # no request log: URLs can carry the token
        pass

    def _send(self, code: int, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if ctype.startswith("text/html") and body:
            body = theme.apply(body.decode("utf-8"), theme.read(self.headers.get("Cookie")),
                               urlparse(self.path).path).encode("utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**HEADERS, "Content-Security-Policy": self.CSP, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in (f"127.0.0.1:{self.server.port}", f"localhost:{self.server.port}",
                                                f"[::1]:{self.server.port}")

    def _cookie_ok(self) -> bool:
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        name = self.server.cookie
        return name in c and secrets.compare_digest(c[name].value, self.server.token)

    def _gate(self, url) -> bool:
        if not self._host_ok():
            self._send(421, b"wrong host", "text/plain; charset=utf-8")
            return False
        q = parse_qs(url.query)
        tok = (q.get("token") or [""])[0]
        if tok and secrets.compare_digest(tok, self.server.token):
            self._send(303, b"", extra={"Location": url.path or "/",
                                        "Set-Cookie": f"{self.server.cookie}={self.server.token}; HttpOnly; SameSite=Strict; Path=/"})
            return False
        if not self._cookie_ok():
            self._send(401, b"Open the console with the link `shi-agent console` printed.",
                       "text/plain; charset=utf-8")
            return False
        return True

    APP = False
    CSP = HEADERS["Content-Security-Policy"]

    def before_view(self, p, q) -> bool:
        """A hook for the app: handle a request that needs no entity view. True if handled."""
        return False

    def app_page(self, v, p, q):
        """A hook for the app: (title, body, active) for a page the console does not have, or None."""
        return None

    def do_GET(self):
        url = urlparse(self.path)
        if url.path.startswith("/static/"):
            name = url.path.rsplit("/", 1)[-1]
            if name in STATIC_FILES and self._host_ok():
                ctype = "text/javascript; charset=utf-8" if name.endswith(".js") else "text/css; charset=utf-8"
                return self._send(200, (STATIC / name).read_bytes(), ctype)
            return self._send(404, b"", "text/plain; charset=utf-8")
        if not self._gate(url):
            return
        q = parse_qs(url.query)
        if url.path == "/theme":
            choice = (q.get("to") or [""])[0]
            if choice not in theme.CHOICES:
                return self._send(400, b"theme must be system, light or dark", "text/plain; charset=utf-8")
            return self._send(303, b"", extra={"Location": theme.safe_back((q.get("back") or ["/"])[0]),
                                                "Set-Cookie": theme.set_cookie(choice)})
        if self.before_view(url.path.rstrip("/") or "/", q):
            return
        try:
            v = View(self.server.home)
        except Exception as exc:
            return self._send(500, f"cannot read the entity: {type(exc).__name__}".encode(), "text/plain; charset=utf-8")
        try:
            p = url.path.rstrip("/") or "/"
            if p == "/export/audit.json":
                body = json.dumps(export_mod.audit_bundle(v.chain, v.info.get("seal") or {}), indent=1).encode()
                return self._send(200, body, "application/json; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="audit.json"'})
            if p == "/export/principal.json":
                body = json.dumps(export_mod.principal_bundle(v.chain), indent=1, ensure_ascii=False).encode()
                return self._send(200, body, "application/json; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="principal.json"'})
            routes = {"/": page_overview, "/turns": page_turns, "/governance": page_governance,
                      "/memory": page_memory, "/proposals": page_proposals, "/chain": page_chain,
                      "/export": page_export, "/alerts": observe.page_alerts,
                      "/activity": observe.page_activity, "/glossary": observe.page_glossary,
                      "/nhe": page_nhe, "/host": page_host}
            active = p
            extra = self.app_page(v, p, q)
            if extra:
                title, body, active = extra
            elif p in routes:
                title, body = routes[p](v, q)
            elif p.startswith("/turn/") and p[6:].isdigit():
                title, body = page_turn(v, int(p[6:]))
                active = "/turns"
            elif p.startswith("/block/") and p[7:].isdigit():
                title, body = page_block(v, int(p[7:]))
                active = "/chain"
            elif p == "/halt":
                title, body = page_halt(v, self.server.csrf)
            else:
                return self._send(404, b"not found", "text/plain; charset=utf-8")
            self._send(200, shell(v, active, title, body, self.server.csrf, self.APP).encode("utf-8"))
        finally:
            v.close()

    def do_POST(self):
        url = urlparse(self.path)
        if not self._gate(url):
            return
        if url.path != "/halt":
            return self._send(405, b"", "text/plain; charset=utf-8")
        n = body_length(self.headers, 4096)
        if n is None:
            return self._send(400, b"bad Content-Length", "text/plain; charset=utf-8")
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        if not secrets.compare_digest((form.get("csrf") or [""])[0], self.server.csrf):
            return self._send(403, b"bad form token", "text/plain; charset=utf-8")
        reason = (form.get("reason") or [""])[0].strip()
        if not reason:
            return self._send(400, b"a halt needs a reason", "text/plain; charset=utf-8")
        req = self.server.home / HALT_REQUEST
        try:
            fd = os.open(req, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"reason": reason[:500], "requested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, fh)
        except FileExistsError:
            pass
        self._send(303, b"", extra={"Location": "/halt"})


def serve(home: Path, port: int = 8765) -> None:
    srv = Console(home, port)
    print(f"shi-agent console for {home}\nOpen: {srv.url}\n(loopback only; Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
