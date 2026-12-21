# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
"""export.py - two exports, two audiences, never merged (the salucaos AUDITOR-EXPORT design).

audit      For a stranger: a reviewer, an insurer, a court. Every block's seq, time, kind, link, hash,
           signer and signature, plus the seal and the genesis public keys. CONTENT-BLIND by shape: it is
           built from columns that hold no payload, so no conversation or memory text can reach it. It
           proves what happened and in what order, and that nothing was edited, inserted or removed. It
           does not show what was said; the hash commits to it without revealing it.
principal  For the DRI: everything, content included (Constitution Principle 12, relationship
           portability).
"""
from __future__ import annotations

import time

from . import crypto
from .chain import GENESIS_PREV, Chain

ANSWER = ("You can get your data out. `shi-agent export` writes everything this entity holds, content "
          "included, as JSON (Principle 12). `shi-agent export --audit` writes the content-blind audit "
          "record, which a stranger can verify with `shi-agent verify-audit FILE` without seeing a word "
          "of the conversation.")


def audit_bundle(chain: Chain, seal: dict) -> dict:
    rows = chain.db.execute("SELECT seq, ts, kind, prev, hash, signer, sig FROM blocks ORDER BY seq").fetchall()
    g = chain.genesis()
    return {
        "kind": "shi-agent.audit",
        "version": 1,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "content_blind": True,
        "what_it_proves": "what happened, in what order, signed by whom; any edit, insertion or removal "
                          "breaks it. It does not contain what was said.",
        "dri_pubkey": g.payload["dri_pubkey"] if g else None,
        "operating_pubkey": g.payload["operating_pubkey"] if g else None,
        "constitution_hash": seal.get("constitution_hash"),
        "retire_pubkey": seal.get("retire_pubkey"),
        "blocks": [{"seq": r[0], "ts": r[1], "kind": r[2], "prev": r[3], "hash": r[4], "signer": r[5], "sig": r[6]}
                   for r in rows],
    }


def principal_bundle(chain: Chain) -> dict:
    return {"kind": "shi-agent.principal", "version": 1, "answer": ANSWER,
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "blocks": [b.__dict__ for b in chain.blocks()]}


def verify_audit_bundle(bundle: dict) -> tuple[bool, str]:
    """Checks links, order, signatures and signers. A stranger can run this; it needs no content."""
    if bundle.get("kind") != "shi-agent.audit":
        return False, "not a shi-agent audit bundle"
    keys = {bundle.get("dri_pubkey"), bundle.get("operating_pubkey")}
    prev, n = GENESIS_PREV, 0
    for b in bundle.get("blocks", []):
        if b["seq"] != n:
            return False, f"gap or reorder at seq {n}"
        if b["prev"] != prev:
            return False, f"broken link at seq {b['seq']}"
        if b["signer"] not in keys:
            return False, f"block {b['seq']} signed by an unknown key"
        if not crypto.verify(b["signer"], bytes.fromhex(b["hash"]), b["sig"]):
            return False, f"block {b['seq']} signature invalid"
        if n == 0 and (b["kind"] != "genesis" or b["signer"] != bundle.get("dri_pubkey")):
            return False, "block 0 is not a genesis block signed by the DRI"
        prev, n = b["hash"], n + 1
    if n == 0:
        return False, "empty"
    return True, f"{n} blocks: links, order, signers and signatures verified (content not included)"
