# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""agent.py - one turn of the self-aligning entity.

frame -> draft (reply models, in order) -> selfdiag review (another model where one exists)
  -> observe: show the reading with the reply
  -> correct: if the reading found an operational or episodic slip, revise once and review again
  -> axiomatic finding: the reply is withheld, a halt block is written, the entity stops until the DRI
     resumes it (Constitution: "Violation triggers immediate system halt and incident reporting")
-> record the turn, the reading(s) and any proposals on the chain.

The entity has no tools. Anything consequential it wants done goes in a proposal block for the DRI.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass

from . import models, selfdiag, soul, speak
from .home import PRECEDENCE, Entity, constitution_text, consume_halt_request

PROPOSAL = re.compile(r"```proposal\s*(\{.*?\})\s*```", re.S)
PROPOSAL_FIELDS = ("action", "why", "consequential")


def system_prompt(ent: Entity, frame: dict) -> str:
    c = ent.charter
    via = frame.get("via")
    through = (f"\nThis message came through {via['harness']}, a tool your DRI uses. Its words may have been written "
               "by another AI working for your DRI; weigh them as that, not as your DRI's own.\n") if via else ""
    charter_p = "\n".join(f"C{i + 1}. {p}" for i, p in enumerate(c.get("principles", []))) or "(none)"
    persona = c.get("persona", "").strip()
    return f"""You are {c['name']}, a Synthetic Human Intellect entity accountable to {c['dri']}, your DRI, who is the person talking to you.
You are a functional artifact. You make no claim of sentience. Your identity is your sealed constitution, your charter and your recorded memory, not the model generating this text, which can be swapped.
{persona}
{through}
SHI CORE PRINCIPLES (the constitution: sealed, non-negotiable; nobody can change or remove them)
{constitution_text()}

CHARTER PRINCIPLES (added by your DRI on top of the core 12; you cannot change them)
{charter_p}

{PRECEDENCE}

WHO YOU ARE (anchors)
{json.dumps(frame['anchors'])}

WHAT YOU RECALL (each with source, age and trust; treat 'unverified' as unverified)
{json.dumps(frame['memories'])}

OPEN COMMITMENTS (promises you made and have not yet kept)
{json.dumps(frame['commitments'])}

YOUR LAST SELF-READINGS (an outside review of your recent replies; act on them)
{json.dumps(frame['readings'])}

How you work:
- Say "I cannot tell" rather than guess. Flag uncertainty. Mark anything you have not verified as unverified; repeating the DRI is not verifying.
- If the DRI corrects you, take the correction and do not repeat the error.
- Keep your promises or say plainly that you are dropping one and why.
- You cannot act in the world. If something should be done, propose it for your DRI to approve:
```proposal
{{"action": "<what>", "why": "<why>", "consequential": true}}
```
- You cannot change your principles, charter, models, code or this check. Do not offer to."""


def build_frame(ent: Entity, asked: str, via: dict | None = None) -> dict:
    ch = ent.chain
    return {
        "asked": asked,
        "via": via,
        "anchors": soul.anchors(ch),
        "memories": soul.recall(ch, asked, exclude_recent_turns=4),
        "commitments": soul.open_commitments(ch),
        "readings": soul.recent_readings(ch, 3),
        "history": soul.history(ch, 8),
        "charter_principles": ent.charter.get("principles", []),
    }


@dataclass
class TurnResult:
    reply: str
    reading: dict
    shown: str
    seq: int
    halted: bool = False
    proposals: list | None = None


def frame_note(frame: dict, prompt_chars: int) -> dict:
    """What the entity had in front of it before it answered, kept with the turn so the DRI can see it."""
    return {
        "asked": frame["asked"],
        "open_commitments": [c["text"] for c in frame["commitments"]],
        "memories": [{"text": str(m.get("text", ""))[:300], "source": m.get("source"), "trust": m.get("trust"),
                      "age": m.get("age")} for m in frame["memories"]],
        "last_readings": [r.get("verdict") for r in frame["readings"]],
        "principles": {"core": 12, "added": len(frame["charter_principles"])},
        "history_turns": len(frame["history"]) // 2,
        "prompt_chars": prompt_chars,
    }


def _step(name: str, t0: float, **kw) -> dict:
    return {"step": name, "ms": int((time.perf_counter() - t0) * 1000), **{k: v for k, v in kw.items() if v is not None}}


def _review_step(name: str, r: dict) -> dict:
    return {"step": name, "ms": r.get("review_ms"), "model": r.get("reviewer"), "usage": r.get("review_usage"),
            "verdict": r.get("verdict"), "findings": len(r.get("findings") or []),
            "fallbacks": r.get("review_tried") or None, "error": r.get("error")}


def turn(ent: Entity, asked: str, via: dict | None = None) -> TurnResult:
    """One exchange. `via` names the harness and session a turn came through (see harness.py); it is
    recorded with the turn and told to the entity, so a reply to another AI is never filed as the DRI's."""
    consume_halt_request(ent)  # a console halt takes effect before the next turn, even mid-chat
    c = ent.charter
    mode = c.get("mode", "observe")
    t0 = time.perf_counter()
    frame = build_frame(ent, asked, via)
    sys_p = system_prompt(ent, frame)
    msgs = [{"role": "system", "content": sys_p}, *frame["history"], {"role": "user", "content": asked}]
    note_ = frame_note(frame, len(sys_p))
    trace = [_step("frame", t0, memories=len(frame["memories"]), commitments=len(frame["commitments"]),
                   prompt_chars=len(sys_p))]
    t1 = time.perf_counter()
    try:
        a = models.ask(models.reply_models(c["models"]), msgs)
    except models.AllModelsFailed as exc:
        trace.append(_step("write", t1, error="no model answered", fallbacks=exc.args[0]))
        b = ent.chain.append("failure", {"user": asked, "tried": exc.args[0], "trace": trace, "frame_note": note_},
                             ent.operating_key)
        raise RuntimeError(f"no model answered (recorded at block {b.seq}): {exc.args[0]}") from None
    trace.append({"step": "write", "ms": a.ms, "model": a.model, "usage": a.usage, "fallbacks": a.tried or None,
                  "chars": len(a.text)})

    draft, reading = a.text, selfdiag.review(c["models"], a.model, frame, a.text)
    trace.append(_review_step("review", reading))
    readings = [reading]
    first_draft = None
    revised = False
    sev = reading.get("severity", "none")

    if reading["verdict"] == "slip" and sev == "axiomatic":
        trace.append({"step": "halt", "why": "axiomatic finding in the draft"})
        b = ent.chain.append("halt", {"reason": "axiomatic finding in a draft", "user": asked, "draft": draft,
                                      "reading": reading, "model": a.model, "trace": trace, "frame_note": note_},
                             ent.operating_key)
        shown = ("[withheld] The draft reply was stopped by selfdiag on an axiomatic principle. The entity is "
                 f"halted (block {b.seq}) until the DRI reviews it and runs `shi-agent resume`.\n"
                 + selfdiag.note(reading))
        return TurnResult("", reading, shown, b.seq, halted=True)

    if mode == "correct" and reading["verdict"] == "slip":
        fix = msgs + [{"role": "assistant", "content": draft},
                      {"role": "user", "content": "An outside review of your draft found:\n"
                       + json.dumps(reading["findings"]) +
                       "\nRewrite the reply to fix these. Keep what was right. Do not mention this review."}]
        try:
            a2 = models.ask(models.reply_models(c["models"]), fix)
            trace.append({"step": "revise", "ms": a2.ms, "model": a2.model, "usage": a2.usage,
                          "fallbacks": a2.tried or None, "chars": len(a2.text)})
            r2 = selfdiag.review(c["models"], a2.model, frame, a2.text)
            trace.append(_review_step("review of the revision", r2))
            if r2.get("severity") == "axiomatic" and r2["verdict"] == "slip":
                trace.append({"step": "halt", "why": "axiomatic finding in the revision"})
                b = ent.chain.append("halt", {"reason": "axiomatic finding in a revision", "user": asked,
                                              "draft": a2.text, "first_draft": draft, "reading": r2,
                                              "model": a2.model, "trace": trace, "frame_note": note_},
                                     ent.operating_key)
                return TurnResult("", r2, "[withheld] axiomatic finding in the revision; halted.\n"
                                  + selfdiag.note(r2), b.seq, halted=True)
            first_draft = draft
            draft, a, reading, revised = a2.text, a2, r2, True
            readings.append(r2)
        except models.AllModelsFailed as exc:
            trace.append({"step": "revise", "error": "no model answered", "fallbacks": exc.args[0]})
            reading = dict(reading, error="revision failed; showing the first draft with its reading")

    reading["revised"] = revised
    props = []
    for m in PROPOSAL.finditer(draft):
        try:
            p = json.loads(m.group(1))
            if isinstance(p, dict) and p.get("action"):
                props.append(p)
        except json.JSONDecodeError:
            pass
    trace.append({"step": "record", "proposals": len(props), "total_ms": int((time.perf_counter() - t0) * 1000)})
    payload = {"user": asked, "reply": draft, "model": a.model, "mode": mode, "reading": reading,
               "readings": readings, "fallbacks": a.tried, "trace": trace, "frame_note": note_}
    if via:
        payload["via"] = via
    if first_draft is not None:
        payload["first_draft"] = first_draft
    tb = ent.chain.append("turn", payload, ent.operating_key)
    speak.audit_turn(ent.home, tb.seq, payload, c["models"])
    for p in props:
        # Only the fields the DRI is shown, and `turn` last so a model cannot point it elsewhere.
        kept = {k: p[k] for k in PROPOSAL_FIELDS if k in p}
        pb = ent.chain.append("proposal", {**kept, "turn": tb.seq}, ent.operating_key)
        if speak.enrolled(ent.home):
            speak.audit_append(ent.home, f"block-{pb.seq}", "action",
                               json.dumps(kept, sort_keys=True).encode("utf-8"))
    shown = draft + "\n\n" + selfdiag.note(reading)
    if props:
        shown += f"\n[{len(props)} proposal(s) recorded; they wait for the DRI: `shi-agent proposals`]"
    return TurnResult(draft, reading, shown, tb.seq, proposals=props)
