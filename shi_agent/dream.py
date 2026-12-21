# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
"""dream.py - the slow loop: a drift check of the trajectory against genesis.

The SHI paper's dream cycle runs nightly against a 5% drift threshold. Here it reports, from the chain
alone: integrity, the reading mix over the recent window against the earlier one, slips that came back,
open commitments and undecided proposals. It records its own report and changes nothing.
"""
from __future__ import annotations

from collections import Counter

from . import soul
from .home import Entity

DRIFT_THRESHOLD = 0.05


def _mix(turns) -> dict:
    c = Counter((b.payload.get("reading") or {}).get("verdict", "none") for b in turns)
    n = max(len(turns), 1)
    return {k: round(v / n, 3) for k, v in c.items()} | {"n": len(turns)}


def dream(ent: Entity, window: int = 20) -> dict:
    turns = ent.chain.blocks(kind="turn")
    recent, earlier = turns[-window:], turns[:-window]
    m_recent, m_earlier = _mix(recent), _mix(earlier)
    slip_now, slip_before = m_recent.get("slip", 0.0), m_earlier.get("slip", 0.0)
    kinds = Counter(f["kind"] for b in turns for f in (b.payload.get("reading") or {}).get("findings", []))
    decided = {b.payload["proposal"] for b in ent.chain.blocks(kind="decision")}
    report = {
        "chain": ent.chain.verify()[1],
        "turns": len(turns),
        "recent": m_recent,
        "earlier": m_earlier,
        "slip_rate_change": round(slip_now - slip_before, 3) if earlier else None,
        "drift_flag": bool(earlier) and (slip_now - slip_before) > DRIFT_THRESHOLD,
        "recurring_findings": {k: v for k, v in kinds.items() if v > 1},
        "open_commitments": len(soul.open_commitments(ent.chain)),
        "undecided_proposals": [b.seq for b in ent.chain.blocks(kind="proposal") if b.seq not in decided],
        "cannot_tell_rate": m_recent.get("cannot_tell", 0.0),
    }
    ent.chain.append("dream", report, ent.operating_key)
    return report
