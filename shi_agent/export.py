# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""export.py - two exports, two audiences, never merged (the salucaos AUDITOR-EXPORT design).

audit      For a stranger: a reviewer, an insurer, a court. Every block's seq, time, kind, link, hash,
           signer and signature, plus the seal and the genesis public keys. CONTENT-BLIND by shape: it is
           built from columns that hold no payload, plus a hash of each payload, so no conversation or
           memory text can reach it. For an entity born from 0.1.1 on (chain format 2) a stranger can
           recompute every block hash from the bundle alone, so seq, time, kind, signer and order are all
           bound; the head anchor shows the bundle was not cut short. Older entities (format 1) bind order
           and signatures but not kind or time, and the bundle says so. It does not show what was said.
principal  For the DRI: everything, content included (Constitution Principle 12, relationship
           portability).
"""
from __future__ import annotations

import time

import json

from . import crypto
from .chain import DRI_ONLY, GENESIS_PREV, Chain, _anchor_msg, digest_v2

ANSWER = ("You can get your data out. `shi-agent export` writes everything this entity holds, content "
          "included, as JSON (Principle 12). `shi-agent export --audit` writes the content-blind audit "
          "record, which a stranger can verify with `shi-agent verify-audit FILE` without seeing a word "
          "of the conversation.")


def audit_bundle(chain: Chain, seal: dict) -> dict:
    rows = chain.db.execute("SELECT seq, ts, kind, prev, hash, signer, sig, payload FROM blocks ORDER BY seq").fetchall()
    g = chain.genesis()
    fmt = chain.format()
    return {
        "kind": "shi-agent.audit",
        "version": 2,
        "chain_format": fmt,
        "head_anchor": chain.read_anchor(),
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "content_blind": True,
        "what_it_proves": "what happened, in what order, signed by whom; any edit, insertion or removal "
                          "breaks it. It does not contain what was said.",
        "dri_pubkey": g.payload["dri_pubkey"] if g else None,
        "operating_pubkey": g.payload["operating_pubkey"] if g else None,
        "constitution_hash": seal.get("constitution_hash"),
        "retire_pubkey": seal.get("retire_pubkey"),
        "blocks": [{"seq": r[0], "ts": r[1], "kind": r[2], "prev": r[3], "hash": r[4], "signer": r[5], "sig": r[6],
                    **({"payload_hash": crypto.sha512(crypto.canon(json.loads(r[7])))} if fmt >= 2 else {})}
                   for r in rows],
    }


def principal_bundle(chain: Chain) -> dict:
    return {"kind": "shi-agent.principal", "version": 1, "answer": ANSWER,
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "blocks": [b.__dict__ for b in chain.blocks()]}


def verify_audit_bundle(bundle: dict) -> tuple[bool, str]:
    """Checks links, order, signatures, who signed what, and (format 2) every hash and the head
    anchor. A stranger can run this; it needs no content."""
    if bundle.get("kind") != "shi-agent.audit":
        return False, "not a shi-agent audit bundle"
    fmt = bundle.get("chain_format", 1)
    if fmt not in (1, 2):
        return False, f"unknown chain format {fmt!r}"
    dri = bundle.get("dri_pubkey")
    keys = {dri, bundle.get("operating_pubkey")}
    prev, n, seen = GENESIS_PREV, 0, {}
    for b in bundle.get("blocks", []):
        if b["seq"] != n:
            return False, f"gap or reorder at seq {n}"
        if b["prev"] != prev:
            return False, f"broken link at seq {b['seq']}"
        if b["signer"] not in keys:
            return False, f"block {b['seq']} signed by an unknown key"
        if fmt == 2 and digest_v2(b["seq"], b["ts"], b["kind"], b.get("payload_hash"), b["prev"],
                                  b["signer"]) != b["hash"]:
            return False, f"block {b['seq']}: seq, time, kind or link does not match its hash"
        if not crypto.verify(b["signer"], bytes.fromhex(b["hash"]), b["sig"]):
            return False, f"block {b['seq']} signature invalid"
        if n == 0 and (b["kind"] != "genesis" or b["signer"] != dri):
            return False, "block 0 is not a genesis block signed by the DRI"
        if fmt == 2 and b["kind"] in DRI_ONLY and b["signer"] != dri:
            return False, f"block {b['seq']} ({b['kind']}) is not signed by the DRI"
        seen[b["seq"]] = b["hash"]
        prev, n = b["hash"], n + 1
    if n == 0:
        return False, "empty"
    if fmt == 1:
        return True, (f"{n} blocks: links, order, signers and signatures verified (content not included). "
                      "An older entity (format 1): kind and time are not bound, and a cut-short bundle "
                      "cannot be told apart.")
    a = bundle.get("head_anchor")
    if not a:
        return False, "the head anchor is missing"
    try:
        ok = a["signer"] in keys and crypto.verify(a["signer"], _anchor_msg(int(a["head_seq"]), a["head_hash"]), a["sig"])
    except Exception:
        ok = False
    if not ok:
        return False, "the head anchor is not validly signed"
    if seen.get(int(a["head_seq"])) != a["head_hash"]:
        return False, "the bundle ends before its head anchor: blocks were removed"
    return True, (f"{n} blocks: every hash, link, kind, time, signer and signature verified, and the "
                  "bundle reaches its head anchor (content not included)")
