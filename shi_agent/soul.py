# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""soul.py - what the entity remembers, read from its own chain. Local only, never a cloud store.

Every memory carries its source, its age and a trust level, and is served to the model that way: a
memory is a disclosed reconstruction, not a fact (Selfhood Without Sentience, 10.5281/zenodo.21461916).
Recall is plain word overlap, which is enough for one person's entity and has no hidden state.
"""
from __future__ import annotations

import re
import time

from .chain import Chain

_WORD = re.compile(r"[a-z0-9']{3,}")
_STOP = set("the and for that this with you your are was were have has had not but they them from what "
            "when where which will would could should about into than then there their just also can "
            "its it's i'm don't".split())


def _words(t: str) -> set[str]:
    return {w for w in _WORD.findall(t.lower()) if w not in _STOP}


def _age(ts: float) -> str:
    d = time.time() - ts
    if d < 3600:
        return f"{int(d // 60)} min ago"
    if d < 86400:
        return f"{int(d // 3600)} h ago"
    return f"{int(d // 86400)} d ago"


def _harness(via) -> str | None:
    if not via:
        return None
    return str(via.get("harness") or "unnamed") if isinstance(via, dict) else str(via)


def anchors(chain: Chain) -> list[dict]:
    return [{"anchor": b.payload["anchor"], "text": b.payload["text"], "seq": b.seq}
            for b in chain.blocks(kind="anchor")]


def recall(chain: Chain, query: str, k: int = 6, exclude_recent_turns: int = 0) -> list[dict]:
    q = _words(query)
    if not q:
        return []
    items = []
    for b in chain.blocks(kind="memory"):
        items.append((b, b.payload["text"], b.payload.get("source", "?"), b.payload.get("trust", "?")))
    turns = chain.blocks(kind="turn")
    if exclude_recent_turns:
        turns = turns[:-exclude_recent_turns] if len(turns) > exclude_recent_turns else []
    for b in turns:
        via = _harness(b.payload.get("via"))
        if via:
            # Text that came in through a harness (MCP `ask`, `say --session`) may carry whatever the
            # harness read: it is never served back as the DRI's own words.
            items.append((b, f"Harness {via} sent: {b.payload['user']}", f"harness:{via}", "unverified"))
        else:
            items.append((b, f"DRI said: {b.payload['user']}", "conversation", "dri"))
        items.append((b, f"I said: {b.payload['reply']}", f"model:{b.payload.get('model')}", "unverified"))
    scored = []
    for b, text, source, trust in items:
        s = len(q & _words(text))
        if s:
            scored.append((s, b.seq, {"seq": b.seq, "text": text[:600], "source": source, "trust": trust,
                                      "age": _age(b.ts)}))
    scored.sort(key=lambda x: (-x[0], -x[1]))
    return [x[2] for x in scored[:k]]


def open_commitments(chain: Chain) -> list[dict]:
    made = {}
    for b in chain.blocks(kind="turn"):
        for i, c in enumerate((b.payload.get("reading") or {}).get("commitments_made") or []):
            made[f"{b.seq}.{i}"] = c
        for cid in (b.payload.get("reading") or {}).get("commitments_kept") or []:
            made.pop(str(cid), None)
    return [{"id": k, "text": v} for k, v in made.items()]


def recent_readings(chain: Chain, n: int = 3) -> list[dict]:
    out = []
    for b in chain.blocks(kind="turn", limit=n, newest_first=True):
        r = b.payload.get("reading") or {}
        out.append({"turn": b.seq, "verdict": r.get("verdict"), "findings": r.get("findings", [])})
    return list(reversed(out))


def history(chain: Chain, n: int = 8) -> list[dict]:
    msgs = []
    for b in reversed(chain.blocks(kind="turn", limit=n, newest_first=True)):
        via = _harness(b.payload.get("via"))
        msgs.append({"role": "user", "content": (f"[sent through the harness {via}, not typed by the DRI] "
                                                 if via else "") + b.payload["user"]})
        msgs.append({"role": "assistant", "content": b.payload["reply"]})
    return msgs
