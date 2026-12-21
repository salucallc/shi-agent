# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
"""seal.py - seal the constitution once, then destroy the key that sealed it.

Same design as salucaos shi/constitution/seal.py and retirement.py (SALUCA-027), simplified for one
DRI: K_retire is generated, signs the canonical constitution, and its private half is dropped in the
same function. There is no share split and no baselining window, so the constitution can never be
amended. To evolve governance, run genesis for a NEW entity.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import constitution, crypto


def seal_constitution() -> dict:
    k_retire = crypto.new_key()
    canon = constitution.canonical_bytes()
    s = {
        "constitution_version": constitution.SOURCE["constitution_version"],
        "constitution_hash": constitution.constitution_hash(),
        "retire_pubkey": crypto.pub_hex(k_retire),
        "signature": crypto.sign(k_retire, canon),
        "sealed_at": time.time(),
        "algo": "ed25519",
    }
    del k_retire  # the private half is never written anywhere; this is the only reference
    return s


def save(s: dict, path: Path) -> None:
    Path(path).write_text(json.dumps(s, indent=2, sort_keys=True), encoding="utf-8")


def load(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def verify(s: dict) -> tuple[bool, str]:
    if s.get("constitution_hash") != constitution.constitution_hash():
        return False, "constitution text does not match the sealed hash (the principles were altered)"
    if not crypto.verify(s["retire_pubkey"], constitution.canonical_bytes(), s["signature"]):
        return False, "seal signature invalid"
    return True, "seal valid"
