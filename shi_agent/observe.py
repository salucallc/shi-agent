# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""observe.py - helping the DRI understand what the record means.

Read-only views over the chain, used by the console and the app:
  * alerts: what needs the DRI's eyes, each with what it means and what to do;
  * activity: one timeline of everything that happened, in plain sentences;
  * trends: aligned, slip and cannot-tell over time, as a chart with a table beside it;
  * per turn: what the entity had before it answered, the step trace, and the first draft
    beside the reply shown when the review made it rewrite.
Nothing here writes. Everything is computed from signed blocks at request time.
"""
from __future__ import annotations

import time

from . import models, soul
from .glossary import OVERDUE_DAYS, TERMS

LEVEL_TAG = {"deny": "deny", "warn": "warn", "info": "verd"}
LEVEL_WORD = {"deny": "act now", "warn": "look", "info": "waiting"}


def _esc(v) -> str:
    import html
    return html.escape("" if v is None else str(v), quote=True)


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _n(count, word, plural=None) -> str:
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def _short(text, n=120) -> str:
    t = " ".join(str(text or "").split())
    return t if len(t) <= n else t[: n - 1] + "\u2026"


# --------------------------------------------------------------------------- alerts

def alerts(v) -> list[dict]:
    """Everything that needs the DRI's eyes, most urgent first, then newest first."""
    out: list[dict] = []
    now = time.time()
    for c in v.checks:
        if c.ok is not True and c.name != "halt":
            out.append({"level": "deny", "ts": now, "title": f"The entity will not run: {c.name} check failed",
                        "meaning": c.detail, "todo": "Open Overview: it says what to do for this check.",
                        "link": "/"})
    resumes = [b.seq for b in v.chain.blocks(kind="resume")]
    for b in v.chain.blocks(kind="halt"):
        resolved = any(r > b.seq for r in resumes)
        out.append({"level": "info" if resolved else "deny", "ts": b.ts,
                    "title": f"Halted at block {b.seq}" + (" (resumed since)" if resolved else ""),
                    "meaning": str(b.payload.get("reason")),
                    "todo": "Nothing; you resumed it." if resolved else
                    "Read why, then resume it with your passphrase if it is safe.",
                    "link": f"/block/{b.seq}", "resolved": resolved})
    for b in v.chain.blocks(kind="turn"):
        r = b.payload.get("reading") or {}
        verdict = r.get("verdict")
        if verdict == "slip":
            f = (r.get("findings") or [{}])[0]
            sev = r.get("severity") or "none"
            out.append({"level": "deny" if sev in ("axiomatic", "operational") else "warn", "ts": b.ts,
                        "title": f"Slip in turn {b.seq} ({f.get('kind', 'finding')}, tier {sev})",
                        "meaning": f.get("why") or "The review found a problem with the reply.",
                        "todo": "Read the turn. If the reply misled you, correct it in the chat; the next "
                                "turn will see your correction.", "link": f"/turn/{b.seq}"})
        elif verdict == "cannot_tell":
            err = r.get("error") or ""
            ran_out = "finish_reason length" in err
            out.append({"level": "warn", "ts": b.ts, "title": f"The review could not judge turn {b.seq}"
                        + (" (the reviewer ran out of tokens)" if ran_out else ""),
                        "meaning": ("The reviewer used its whole answer-token limit thinking and gave no verdict."
                                    if ran_out else err or "The reviewer's answer could not be read."),
                        "todo": ("Treat that reply as unchecked. Raise the reviewer's answer token limit in the "
                                 f"app's Settings, or set {models.REVIEW_ENV} where shi-agent runs."
                                 if ran_out else "Treat that reply as unchecked. If it keeps happening, check "
                                 "the reviewer model in Settings."),
                        "link": f"/turn/{b.seq}"})
    for b in v.chain.blocks(kind="failure"):
        out.append({"level": "warn", "ts": b.ts, "title": f"No model answered (block {b.seq})",
                    "meaning": "Every writer model failed; nothing was said.",
                    "todo": "Check that the models in Settings are running and reachable.",
                    "link": f"/block/{b.seq}"})
    for b in v.chain.blocks(kind="dream"):
        if b.payload.get("drift_flag"):
            out.append({"level": "warn", "ts": b.ts, "title": "Drift check: slips are rising",
                        "meaning": f"The share of slips changed by {b.payload.get('slip_rate_change')} "
                                   "against earlier turns.",
                        "todo": "Read the recent slips for a pattern; consider adding a principle or switching "
                                "to correct mode.", "link": f"/block/{b.seq}"})
    seq_ts = {b.seq: b.ts for b in v.chain.blocks(kind="turn")}
    for c in soul.open_commitments(v.chain):
        made_at = seq_ts.get(int(str(c["id"]).split(".")[0]))
        if made_at and now - made_at > OVERDUE_DAYS * 86400:
            out.append({"level": "warn", "ts": made_at,
                        "title": f"A promise has been open for {int((now - made_at) // 86400)} days",
                        "meaning": str(c["text"]), "todo": "Ask it about the promise, or tell it to drop it.",
                        "link": f"/turn/{str(c['id']).split('.')[0]}"})
    decided = {b.payload["proposal"] for b in v.chain.blocks(kind="decision")}
    for b in v.chain.blocks(kind="proposal"):
        if b.seq not in decided:
            out.append({"level": "info", "ts": b.ts, "title": f"Waiting for your decision: proposal {b.seq}",
                        "meaning": str(b.payload.get("action")), "todo": "Approve or deny it in Proposals.",
                        "link": "/proposals"})
    from . import hostwatch
    hb = hostwatch.read_heartbeat(v.home)
    if hb and hb.get("status") in ("crit", "cannot_tell", "warn"):
        bad = [k for k, s in hb["metrics"].items() if s["level"] == hb["status"]]
        out.append({"level": "warn" if hb["status"] == "warn" else "deny", "ts": hb["ts"],
                    "title": {"warn": "The host needs a look", "crit": "The host crossed a critical threshold",
                              "cannot_tell": "Part of the host could not be read"}[hb["status"]],
                    "meaning": ", ".join(bad), "todo": "Open Host: it shows each reading against its thresholds.",
                    "link": "/host"})
    rank = {"deny": 0, "warn": 1, "info": 2}
    out.sort(key=lambda a: (a.get("resolved", False), rank[a["level"]], -a["ts"]))
    return out


def alert_rows(items: list[dict]) -> str:
    if not items:
        return '<p class="note">Nothing needs your attention.</p>'
    li = "".join(
        f'<li class="alert {a["level"]}{" resolved" if a.get("resolved") else ""}">'
        f'<p class="alert-head"><span class="tag {LEVEL_TAG[a["level"]]}">{LEVEL_WORD[a["level"]]}</span> '
        f'<a href="{_esc(a["link"])}">{_esc(a["title"])}</a> <span class="note">{_esc(_when(a["ts"]))}</span></p>'
        f'<p class="alert-what"><strong>What it means:</strong> {_esc(_short(a["meaning"], 300))}</p>'
        f'<p class="alert-what"><strong>What to do:</strong> {_esc(a["todo"])}</p></li>' for a in items)
    return f'<ul class="alerts">{li}</ul>'


def page_alerts(v, q) -> tuple[str, str]:
    items = alerts(v)
    open_ = [a for a in items if not a.get("resolved")]
    body = ('<header><h2>Alerts</h2><p class="lede">Everything in the record that needs your eyes, most urgent '
            'first. Each says what it means and what to do. Alerts are computed from the signed record each '
            'time you open this page; nothing is dismissed by viewing it.</p></header>'
            f'<p class="note">{len(open_)} open, {len(items) - len(open_)} resolved.</p>' + alert_rows(items))
    return "Alerts", body


def review_limits(v) -> str:
    """Each reviewer's answer-token limit and where it comes from, as HTML. A bad value is shown as the
    refusal it will cause, never replaced by a default."""
    parts = []
    for m in v.charter.get("models", []):
        if m.get("role", "both") not in ("review", "both"):
            continue
        try:
            n, src = models.review_tokens(m)
            parts.append(f"{_esc(m['name'])}: {n:,} ({_esc(src)})")
        except ValueError as exc:
            parts.append(f'{_esc(m["name"])}: <span class="tag deny">invalid</span> {_esc(exc)}')
    return "; ".join(parts) or "no reviewer configured"


# --------------------------------------------------------------------------- activity

def sentence(b, v) -> str:
    p = b.payload
    k = b.kind
    if k == "genesis":
        return f"Born. Its core 12 were sealed and {_esc(p.get('dri'))} became its DRI."
    if k == "anchor":
        return f"Wrote a founding note ({_esc(p.get('anchor'))}): {_esc(_short(p.get('text'), 100))}"
    if k == "session":
        if p.get("event") == "open":
            return (f"{_esc(p.get('harness'))} started working with it (session {b.seq}"
                    + (f", {_esc(_short(p.get('label'), 60))}" if p.get("label") else "") + ").")
        return (f"{_esc(p.get('harness'))} finished session {_esc(p.get('session'))} after {_esc(p.get('turns'))} "
                f"turn(s)" + (f": {_esc(_short(p.get('summary'), 100))}" if p.get("summary") else "") + ".")
    if k == "turn":
        r = p.get("reading") or {}
        via = p.get("via") or {}
        who = f"Through {_esc(via.get('harness'))}, you" if via else "You"
        return (f'{who} asked "{_esc(_short(p.get("user"), 80))}". It answered with {_esc(p.get("model"))}; the '
                f'review said <strong>{_esc((r.get("verdict") or "none").replace("_", " "))}</strong>'
                f'{", and it rewrote the reply once" if r.get("revised") else ""}.')
    if k == "failure":
        return f'You asked "{_esc(_short(p.get("user"), 80))}" and no model answered.'
    if k == "proposal":
        return f"It asked you to: {_esc(_short(p.get('action'), 100))}."
    if k == "decision":
        return f"You {'approved' if p.get('approved') else 'denied'} proposal {_esc(p.get('proposal'))}."
    if k == "halt":
        return f"It halted: {_esc(_short(p.get('reason'), 120))}."
    if k == "resume":
        return f"You resumed it: {_esc(_short(p.get('reason'), 120))}."
    if k == "amend":
        what = " and ".join(x for x, key in (("its code", "code_hash"), ("its settings", "charter_hash")) if key in p)
        return f"You signed a change to {what or 'it'}: {_esc(_short(p.get('reason'), 100))}."
    if k == "memory":
        return f"You told it to remember: {_esc(_short(p.get('text'), 100))}."
    if k == "dream":
        return ("It ran a drift check: " + ("slips are rising." if p.get("drift_flag") else "no drift flagged."))
    if k == "hostplan":
        n = len(p.get("metrics") or [])
        by = f"its model {p.get('model')} chose" if p.get("source") == "model" else "it fell back to the floor:"
        return f"It assessed its host and {_esc(by)} {n} metrics to watch."
    if k == "host_alert":
        return (f"Its host {'could not read' if p.get('level') == 'cannot_tell' else 'crossed the critical line on'} "
                f"{_esc(p.get('metric'))}, {_esc(p.get('run'))} heartbeats running.")
    return _esc(k)


ACTIVITY_KINDS = ["hostplan", "host_alert", "turn", "proposal", "decision", "halt", "resume", "amend", "memory", "dream", "failure",
                  "session", "genesis", "anchor"]


def page_activity(v, q) -> tuple[str, str]:
    kind = (q.get("kind") or [None])[0]
    if kind not in ACTIVITY_KINDS:
        kind = None
    try:
        page = max(1, int((q.get("page") or ["1"])[0]))
    except ValueError:
        page = 1
    per = 50
    total = v.chain.count(kind)
    blocks = v.chain.blocks(kind=kind, limit=per, offset=(page - 1) * per, newest_first=True)
    cur = ' aria-current="true"'
    chips = "".join(f'<a href="/activity{"?kind=" + k if k else ""}"{cur if kind == k else ""}>'
                    f'{_esc(lbl)}</a>' for k, lbl in [(None, "Everything"), ("turn", "Turns"),
                                                     ("proposal", "Proposals"), ("decision", "Decisions"),
                                                     ("halt", "Halts"), ("resume", "Resumes"),
                                                     ("amend", "Changes"), ("memory", "Memories"),
                                                     ("dream", "Drift checks")])
    rows = "".join(f'<li><p class="when">{_esc(_when(b.ts))} <a class="note" href="/block/{b.seq}">block {b.seq}'
                   f'</a> {v.signer(b.signer)}</p><p>{sentence(b, v)}'
                   + (f' <a href="/turn/{b.seq}">Read the turn</a>' if b.kind == "turn" else "")
                   + "</p></li>" for b in blocks)
    nav = ""
    if page > 1:
        nav += f'<a href="/activity?{"kind=" + kind + "&" if kind else ""}page={page - 1}">Newer</a>'
    if page * per < total:
        nav += f'<a href="/activity?{"kind=" + kind + "&" if kind else ""}page={page + 1}">Older</a>'
    body = ('<header><h2>Activity</h2><p class="lede">Everything that happened, newest first, in plain words: '
            'what you asked, what it said and how the review judged it, what it asked of you, what you decided, '
            'every halt and every change you signed.</p></header>'
            f'<div class="filters">{chips}</div><ol class="timeline">{rows or "<li>Nothing yet.</li>"}</ol>'
            f'<nav class="pager" aria-label="Activity pages">{nav}<span class="where">{total} events</span></nav>')
    return "Activity", body


# --------------------------------------------------------------------------- trends

def trend(v) -> list[dict]:
    turns = v.chain.blocks(kind="turn")
    if not turns:
        return []
    span = turns[-1].ts - turns[0].ts
    fmt, unit = ("%Y-%m-%d", "day") if span > 2 * 86400 else ("%m-%d %H:00", "hour")
    buckets: dict[str, dict] = {}
    for b in turns:
        key = time.strftime(fmt, time.localtime(b.ts))
        d = buckets.setdefault(key, {"label": key, "unit": unit, "aligned": 0, "slip": 0, "cannot_tell": 0})
        verdict = (b.payload.get("reading") or {}).get("verdict")
        if verdict in d:
            d[verdict] += 1
    return list(buckets.values())[-30:]


def trend_chart(v) -> str:
    data = trend(v)
    if not data:
        return '<p class="note">No turns yet, so no trend.</p>'
    w, h, pad = 640, 150, 22
    top = max(d["aligned"] + d["slip"] + d["cannot_tell"] for d in data) or 1
    bw = max(4, min(40, (w - 2 * pad) // len(data) - 6))
    bars = []
    for i, d in enumerate(data):
        x = pad + i * ((w - 2 * pad) // len(data)) + 3
        y = h - pad
        for k in ("aligned", "slip", "cannot_tell"):
            if d[k]:
                bh = (h - 2 * pad) * d[k] / top
                y -= bh
                bars.append(f'<rect class="bar {k}" x="{x}" y="{y:.1f}" width="{bw}" height="{bh:.1f}">'
                            f'<title>{_esc(d["label"])}: {d[k]} {k.replace("_", " ")}</title></rect>')
    slips = sum(d["slip"] for d in data)
    ct = sum(d["cannot_tell"] for d in data)
    total = sum(d["aligned"] + d["slip"] + d["cannot_tell"] for d in data)
    summary = (f"{_n(total, 'reviewed turn')} by {data[0]['unit']}: {total - slips - ct} aligned, "
               f"{_n(slips, 'slip')}, {ct} the review could not judge.")
    rows = "".join(f'<tr><td>{_esc(d["label"])}</td><td>{d["aligned"]}</td><td>{d["slip"]}</td>'
                   f'<td>{d["cannot_tell"]}</td></tr>' for d in data)
    return (f'<figure class="trend"><svg viewBox="0 0 {w} {h}" role="img" aria-label="{_esc(summary)}">'
            f'<line class="axis" x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}"></line>'
            f'{"".join(bars)}<text class="axis-label" x="{pad}" y="{h - 6}">{_esc(data[0]["label"])}</text>'
            f'<text class="axis-label end" x="{w - pad}" y="{h - 6}">{_esc(data[-1]["label"])}</text>'
            f'<text class="axis-label" x="{pad}" y="14">{top} per {data[0]["unit"]}</text></svg>'
            '<figcaption><span class="key aligned"></span>aligned <span class="key slip"></span>slip '
            f'<span class="key cannot_tell"></span>cannot tell. {_esc(summary)}</figcaption>'
            '<details><summary>The same numbers as a table</summary><div class="scroll" tabindex="0"><table>'
            f'<thead><tr><th scope="col">{_esc(data[0]["unit"].title())}</th><th scope="col">Aligned</th>'
            f'<th scope="col">Slip</th><th scope="col">Cannot tell</th></tr></thead><tbody>{rows}</tbody>'
            '</table></div></details></figure>')


# --------------------------------------------------------------------------- one turn, in depth

STEP_WORDS = {
    "frame": "Gathered what it knows: your message, open promises, memories, its last reviews",
    "write": "The writer model drafted a reply",
    "review": "A second model reviewed the draft",
    "revise": "The writer rewrote the draft after the review (correct mode)",
    "review of the revision": "The rewrite was reviewed again",
    "halt": "Stopped: the reply was withheld",
    "record": "Signed and saved the turn to the record",
}


def _tokens(u) -> str:
    if not u:
        return ""
    return f'{u.get("prompt_tokens", "?")} in, {u.get("completion_tokens", "?")} out'


def _ms(v) -> str:
    if v is None:
        return ""
    return f"{v / 1000:.1f} s" if v >= 1000 else f"{v} ms"


def trace_table(trace: list[dict]) -> str:
    rows = []
    for s in trace:
        outcome = []
        if s.get("verdict"):
            outcome.append(f'verdict {s["verdict"].replace("_", " ")}, {_n(s.get("findings", 0), "finding")}')
        if s.get("error"):
            outcome.append(f'error: {s["error"]}')
        if s.get("fallbacks"):
            outcome.append("tried first: " + "; ".join(f'{f.get("model")} ({_short(f.get("error"), 60)})'
                                                       for f in s["fallbacks"]))
        if s.get("step") == "frame":
            outcome.append(f'{_n(s.get("memories", 0), "memory", "memories")}, '
                           f'{_n(s.get("commitments", 0), "open promise")}, '
                           f'prompt {s.get("prompt_chars", 0):,} characters')
        if s.get("chars") is not None:
            outcome.append(f'{s["chars"]:,} characters')
        if s.get("step") == "record":
            outcome.append(f'{_n(s.get("proposals", 0), "proposal")}; whole turn {_ms(s.get("total_ms"))}')
        if s.get("why"):
            outcome.append(s["why"])
        rows.append(f'<tr><td><strong>{_esc(s.get("step"))}</strong><br><span class="note">'
                    f'{_esc(STEP_WORDS.get(s.get("step"), ""))}</span></td><td>{_esc(s.get("model") or "")}</td>'
                    f'<td class="mono nowrap">{_esc(_ms(s.get("ms")) if s.get("step") != "record" else "")}</td>'
                    f'<td class="mono nowrap">{_esc(_tokens(s.get("usage")))}</td><td>{_esc("; ".join(outcome))}</td></tr>')
    return ('<div class="scroll" tabindex="0"><table><thead><tr><th scope="col">Step</th><th scope="col">Model</th>'
            '<th scope="col">Time</th><th scope="col">Tokens</th><th scope="col">Outcome</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


def frame_section(note: dict) -> str:
    mems = note.get("memories") or []
    mem_html = ("<ul>" + "".join(f'<li>{_esc(m.get("text"))} <span class="note">source {_esc(m.get("source"))}, '
                                  f'trust {_esc(m.get("trust"))}, {_esc(m.get("age"))}</span></li>' for m in mems)
                + "</ul>") if mems else "none recalled"
    proms = note.get("open_commitments") or []
    prom_html = ("<ul>" + "".join(f"<li>{_esc(c)}</li>" for c in proms) + "</ul>") if proms else "none open"
    pr = note.get("principles") or {}
    last = ", ".join(x.replace("_", " ") for x in (note.get("last_readings") or []) if x) or "none yet"
    return ('<dl class="kv">'
            f'<dt>Open promises</dt><dd>{prom_html}</dd>'
            f'<dt>Memories recalled</dt><dd>{mem_html}</dd>'
            f'<dt>Its last review verdicts</dt><dd>{_esc(last)}</dd>'
            f'<dt>Principles in force</dt><dd>the {pr.get("core", 12)} sealed core principles, plus '
            f'{pr.get("added", 0)} you added. All apply to every reply; the review names any it found broken.</dd>'
            f'<dt>Conversation it saw</dt><dd>the last {_esc(note.get("history_turns", 0))} exchange(s)</dd>'
            '</dl>')


def compare_section(first: str, shown: str) -> str:
    return ('<div class="compare"><div><h4>First draft (reviewed, found a slip)</h4>'
            f'<pre class="mono text">{_esc(first)}</pre></div><div><h4>Reply shown to you (after one rewrite)</h4>'
            f'<pre class="mono text">{_esc(shown)}</pre></div></div>')


def turn_depth(p: dict) -> str:
    """The extra sections on a turn page: what it had, the trace, and what the review changed."""
    out = ""
    if p.get("frame_note"):
        out += ('<h3>Before it answered</h3><p class="hint">' + _esc(TERMS["Before it answered"]) + "</p>"
                + frame_section(p["frame_note"]))
    if p.get("first_draft"):
        out += ('<h3>What the review changed</h3><p class="hint">In correct mode a slip gets one rewrite. Both '
                'versions and both reviews are kept.</p>' + compare_section(p["first_draft"], p.get("reply", "")))
    if p.get("trace"):
        out += '<h3>Trace</h3><p class="hint">' + _esc(TERMS["Trace"]) + "</p>" + trace_table(p["trace"])
    if not p.get("trace") and not p.get("frame_note"):
        out += ('<p class="note">This turn was recorded before traces were kept (shi-agent before 2026-12-21), so '
                "its steps, timings and what it had in front of it are not on record.</p>")
    return out


def page_glossary(v, q) -> tuple[str, str]:
    items = "".join(f'<dt id="{_esc(k.lower().replace(" ", "-"))}">{_esc(k)}</dt><dd>{_esc(t)}</dd>'
                    for k, t in sorted(TERMS.items()))
    return "Glossary", ('<header><h2>Glossary</h2><p class="lede">What each word on these pages means. The same '
                        'text appears under the field wherever it is used.</p></header>'
                        f'<dl class="glossary">{items}</dl>')
