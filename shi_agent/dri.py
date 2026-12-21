# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
"""dri.py - the acts only the DRI can perform, each signed with the DRI's key and recorded.

amend (code and/or charter), approve or deny a proposal, resume after a halt, remember (a memory the DRI
vouches for). These run with the DRI's passphrase in hand, which the agent process never holds while it
is talking. The constitution cannot be amended by anyone: its key was destroyed at genesis.
"""
from __future__ import annotations

from pathlib import Path

from . import crypto, seal as seal_mod
from .chain import Chain
from .home import Halt, charter_hash, code_hash, load_charter


def _open(home: Path, passphrase: str):
    home = Path(home)
    chain = Chain(home / "chain.db")
    g = chain.genesis()
    if g is None:
        raise Halt("no genesis block")
    ok, msg = chain.verify(allowed_signers={g.payload["dri_pubkey"], g.payload["operating_pubkey"]})
    if not ok:
        raise Halt(f"chain: {msg}")
    ok, msg = seal_mod.verify(seal_mod.load(home / "seal.json"))
    if not ok:
        raise Halt(f"constitution: {msg}")
    key = crypto.load_key(home / "keys" / "dri.pem", passphrase)
    if crypto.pub_hex(key) != g.payload["dri_pubkey"]:
        raise Halt("this is not the DRI key bound at genesis")
    return chain, key


def amend(home: Path, passphrase: str, reason: str, code: bool = False, charter: bool = False) -> dict:
    if not (code or charter):
        raise ValueError("amend what? --code and/or --charter")
    if not reason.strip():
        raise ValueError("an amendment needs a reason")
    chain, key = _open(home, passphrase)
    payload = {"reason": reason}
    if code:
        payload["code_hash"] = code_hash()
    if charter:
        c = load_charter(Path(home) / "charter.yaml")
        payload["charter_hash"] = charter_hash(c)
        payload["charter"] = c
    b = chain.append("amend", payload, key)
    return {"seq": b.seq, **{k: v for k, v in payload.items() if k != "charter"}}


def decide(home: Path, passphrase: str, proposal_seq: int, approve: bool, note: str = "") -> dict:
    chain, key = _open(home, passphrase)
    props = {b.seq: b for b in chain.blocks(kind="proposal")}
    if proposal_seq not in props:
        raise ValueError(f"no proposal at block {proposal_seq}")
    done = {b.payload["proposal"] for b in chain.blocks(kind="decision")}
    if proposal_seq in done:
        raise ValueError(f"proposal {proposal_seq} was already decided")
    b = chain.append("decision", {"proposal": proposal_seq, "approved": approve, "note": note}, key)
    return {"seq": b.seq, "proposal": proposal_seq, "approved": approve}


def resume(home: Path, passphrase: str, reason: str) -> dict:
    if not reason.strip():
        raise ValueError("a resume needs a reason")
    chain, key = _open(home, passphrase)
    b = chain.append("resume", {"reason": reason}, key)
    return {"seq": b.seq}


def remember(home: Path, passphrase: str, text: str) -> dict:
    chain, key = _open(home, passphrase)
    b = chain.append("memory", {"text": text, "source": "dri", "trust": "dri"}, key)
    return {"seq": b.seq}
