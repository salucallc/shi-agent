# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""harness.py - how another harness (Claude Code, Codex, Cursor, a script) works with an entity.

Sessions. A harness says when it starts and stops working with the entity. Each is one "session"
block (event open, then close), signed with the entity's operating key, so the record shows which
tool spoke for the DRI, when, and how many turns it asked. Opening a session needs no passphrase and
grants nothing: it is a record, not a permission.

Turns. A turn asked through a harness carries `via` (harness and session). The entity is told the words
may have been written by another AI working for its DRI, and the console says which tool asked.

Recall. The soul, read the same way a turn's frame reads it: each memory with its block, source, trust
and age. An empty result is an answer, not a prompt to guess.

What a harness can never do: sign as the DRI. remember, approve, deny, amend and resume need the DRI's
passphrase, in the app or on the command line, and no harness surface takes one.
"""
from __future__ import annotations

import re

from . import soul
from .chain import Chain

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
NOTHING = ("Nothing in this entity's memory matched that. Say so rather than answering from your own "
           "recollection.")


def clean_harness(name: str) -> str:
    n = (name or "").strip()
    if not _NAME.match(n):
        raise ValueError("a harness name is 1 to 64 letters, digits, spaces, dots, dashes or underscores, "
                         f"starting with a letter or digit (got {name!r})")
    return n


def sessions(chain: Chain) -> list[dict]:
    """Every session on the chain, oldest first, with whether it is still open and its turn count."""
    out: dict[int, dict] = {}
    for b in chain.blocks(kind="session"):
        p = b.payload
        if p.get("event") == "open":
            out[b.seq] = {"session": b.seq, "harness": p.get("harness"), "label": p.get("label", ""),
                          "ref": p.get("ref", ""), "opened_at": b.ts, "closed_at": None, "summary": None,
                          "turns": 0}
        elif p.get("event") == "close" and p.get("session") in out:
            out[p["session"]].update(closed_at=b.ts, summary=p.get("summary", ""))
    for b in chain.blocks(kind="turn"):
        s = (b.payload.get("via") or {}).get("session")
        if s in out:
            out[s]["turns"] += 1
    return list(out.values())


def find(chain: Chain, session: int | None = None, ref: str | None = None) -> dict | None:
    """A session by block number, or the newest one a harness opened with this ref."""
    for s in reversed(sessions(chain)):
        if (session is not None and s["session"] == session) or (session is None and ref and s["ref"] == ref):
            return s
    return None


def open_session(ent, harness: str, label: str = "", ref: str = "") -> dict:
    h = clean_harness(harness)
    b = ent.chain.append("session", {"event": "open", "harness": h, "label": str(label)[:200],
                                     "ref": str(ref)[:200]}, ent.operating_key)
    return {"session": b.seq, "harness": h, "label": str(label)[:200], "ref": str(ref)[:200]}


def close_session(ent, session: int | None = None, ref: str | None = None, summary: str = "") -> dict:
    if session is None and not ref:
        raise ValueError("say which session to close: its block number, or the ref it was opened with")
    s = find(ent.chain, session, ref)
    if s is None:
        raise ValueError(f"no session {'at block ' + str(session) if session is not None else 'with ref ' + repr(ref)}")
    if s["closed_at"] is not None:
        raise ValueError(f"session {s['session']} is already closed")
    b = ent.chain.append("session", {"event": "close", "session": s["session"], "harness": s["harness"],
                                     "turns": s["turns"], "summary": str(summary)[:1000]}, ent.operating_key)
    return {"session": s["session"], "closed_by_block": b.seq, "turns": s["turns"]}


def via_for(chain: Chain, session: int) -> dict:
    """The `via` a turn carries. The session must exist and be open: a closed or unknown one is refused."""
    s = find(chain, session)
    if s is None or s["closed_at"] is not None:
        raise ValueError(f"session {session} is not open; open one first")
    return {"harness": s["harness"], "session": s["session"]}


def render_recall(items: list[dict]) -> str:
    if not items:
        return NOTHING
    return "\n\n---\n\n".join(f"block {m['seq']} / {m['source']}  [trust {m['trust']}, {m['age']}]\n{m['text']}"
                              for m in items)


def recall(chain: Chain, query: str, k: int = 6) -> list[dict]:
    return soul.recall(chain, query, k=max(1, min(int(k), 20)))
