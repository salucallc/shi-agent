# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""dri.py - the acts only the DRI can perform, each signed with the DRI's key and recorded.

amend (code and/or charter), approve or deny a proposal, resume after a halt, remember (a memory the DRI
vouches for). These run with the DRI's passphrase in hand, which the agent process never holds while it
is talking. The constitution cannot be amended by anyone: its key was destroyed at genesis.
"""
from __future__ import annotations

from pathlib import Path

from . import crypto, seal as seal_mod, speak
from .chain import Chain
from .home import Halt, charter_hash, code_hash, load_charter


def _open(home: Path, passphrase: str):
    home = Path(home)
    chain = Chain(home / "chain.db")
    g = chain.genesis()
    if g is None:
        raise Halt("no genesis block")
    ok, msg = chain.verify(allowed_signers={g.payload["dri_pubkey"], g.payload["operating_pubkey"]},
                           dri_pub=g.payload["dri_pubkey"])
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
    speak.after_amend(home, chain, load_charter(Path(home) / "charter.yaml"))
    return {"seq": b.seq, **{k: v for k, v in payload.items() if k != "charter"}}


def decide(home: Path, passphrase: str, proposal_seq: int, approve: bool, note: str = "",
           seen_digest: str | None = None) -> dict:
    chain, key = _open(home, passphrase)
    props = {b.seq: b for b in chain.blocks(kind="proposal")}
    if proposal_seq not in props:
        raise ValueError(f"no proposal at block {proposal_seq}")
    done = {b.payload["proposal"] for b in chain.blocks(kind="decision")}
    if proposal_seq in done:
        raise ValueError(f"proposal {proposal_seq} was already decided")
    payload = {"proposal": proposal_seq, "approved": approve, "note": note}
    if approve and speak.enrolled(home):
        # NHE authz: the approval becomes an intent-scoped credential bound to what the DRI saw.
        op_key = crypto.load_key(Path(home) / "keys" / "operating.pem")
        payload["nhe_authz"] = speak.authorize(home, proposal_seq, props[proposal_seq].payload, key, op_key,
                                               crypto.pub_hex(key), seen_digest)
    b = chain.append("decision", payload, key)
    return {"seq": b.seq, "proposal": proposal_seq, "approved": approve,
            **({"credential": payload["nhe_authz"]["credential"]} if "nhe_authz" in payload else {})}


def resume(home: Path, passphrase: str, reason: str) -> dict:
    if not reason.strip():
        raise ValueError("a resume needs a reason")
    chain, key = _open(home, passphrase)
    b = chain.append("resume", {"reason": reason}, key)
    return {"seq": b.seq}


def remember(home: Path, passphrase: str, text: str) -> dict:
    chain, key = _open(home, passphrase)
    payload = {"text": text, "source": "dri", "trust": "dri"}
    rid = speak.remember(home, text)
    if rid:
        payload["nhe_record"] = rid
    b = chain.append("memory", payload, key)
    return {"seq": b.seq, **({"nhe_record": rid} if rid else {})}


def rewrap_key(home: Path, passphrase: str) -> dict:
    """Re-encrypt the DRI key with the 0.1.1 wrapping (bcrypt-pbkdf, crypto.KDF_ROUNDS). The key itself
    is unchanged, so nothing in the chain changes. The old file is kept, renamed with TO-DELETE in its
    name: it is a copy of the same key under the weaker wrapping, so delete it once this works."""
    import os
    import time
    chain, key = _open(home, passphrase)
    chain.close()
    path = Path(home) / "keys" / "dri.pem"
    if not crypto.weakly_wrapped(path):
        return {"rewrapped": False, "detail": "the DRI key already uses the current wrapping"}
    new = path.with_name("dri.pem.new")
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(crypto.key_bytes(key, passphrase))
    if crypto.pub_hex(crypto.load_key(new, passphrase)) != crypto.pub_hex(key):
        new.unlink()
        raise RuntimeError("the re-wrapped key did not read back as the same key; nothing was changed")
    old = path.with_name(f"dri.pem.TO-DELETE-weak-wrap-{time.strftime('%Y%m%d-%H%M%S')}")
    os.replace(path, old)
    os.replace(new, path)
    return {"rewrapped": True, "old_file": str(old),
            "detail": f"done; the old, weaker copy is at {old}: delete it once you have checked the new one"}


def nhe_enroll(home: Path, passphrase: str) -> dict:
    """Enrol an entity born before NHE support: identity, operator key, manifest, audit and memory."""
    chain, key = _open(home, passphrase)
    return speak.enroll(home, chain, key, passphrase, load_charter(Path(home) / "charter.yaml"))


def nhe_revoke(home: Path, passphrase: str, reason: str) -> dict:
    """Terminate the entity's NHE identity. Irreversible: the gate refuses it from then on."""
    chain, key = _open(home, passphrase)
    if not speak.enrolled(home):
        raise ValueError("this entity has no NHE identity to revoke")
    return speak.revoke(home, chain, key, passphrase, reason)
