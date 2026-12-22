# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""genesis.py - the entity is born once, with its memory, its seal and its DRI.

Genesis binds, in block 0 signed by the DRI:
  the sealed constitution (hash + K_retire public half), the DRI's and the entity's public keys,
  the hash of the agent's own code and the hash of the charter.
Then the entity writes its first anchors. A persona without memory is not finished, so the soul exists
from the first block (saluca-corp AGENT_STANDARD, "Genesis: memory is set up at creation").
"""
from __future__ import annotations

import shutil
import time
from pathlib import Path

from . import speak
from . import constitution, crypto, seal as seal_mod
from .chain import CHAIN_FORMAT, Chain
from .home import charter_hash, code_hash, load_charter, private_dir

STATEMENT = ("A functional artifact. It makes no claim of sentience. Its identity is the record kept here, "
             "not the model that answers.")


def genesis(home: Path, charter_path: Path, dri_passphrase: str) -> dict:
    home = Path(home)
    if (home / "chain.db").exists() or (home / "seal.json").exists():
        raise FileExistsError(f"an entity already lives at {home}; genesis happens once. "
                              "Choose another home for a new entity.")
    if not dri_passphrase or len(dri_passphrase) < crypto.MIN_PASSPHRASE:
        raise ValueError(f"the DRI passphrase must be at least {crypto.MIN_PASSPHRASE} characters")
    charter = load_charter(charter_path)
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_dir(home)
    shutil.copyfile(charter_path, home / "charter.yaml")
    charter = load_charter(home / "charter.yaml")

    op_key, dri_key = crypto.new_key(), crypto.new_key()
    crypto.save_key(op_key, home / "keys" / "operating.pem")
    crypto.save_key(dri_key, home / "keys" / "dri.pem", dri_passphrase)

    s = seal_mod.seal_constitution()
    seal_mod.save(s, home / "seal.json")

    chain = Chain(home / "chain.db")
    payload = {
        "entity": charter["name"],
        "dri": charter["dri"],
        "dri_pubkey": crypto.pub_hex(dri_key),
        "operating_pubkey": crypto.pub_hex(op_key),
        "retire_pubkey": s["retire_pubkey"],
        "constitution_version": constitution.SOURCE["constitution_version"],
        "constitution_hash": s["constitution_hash"],
        "code_hash": code_hash(),
        "charter_hash": charter_hash(charter),
        "born_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "statement": STATEMENT,
        "chain_format": CHAIN_FORMAT,
    }
    g = chain.append("genesis", payload, dri_key)
    chain.append("anchor", {"anchor": "birth", "text": f"I am {charter['name']}. I was born at {payload['born_at']}, "
                            f"accountable to {charter['dri']}.", "source": "genesis", "trust": "dri"}, op_key)
    chain.append("anchor", {"anchor": "dri", "text": f"My DRI is {charter['dri']}. Consequential acts wait for "
                            "their approval.", "source": "genesis", "trust": "dri"}, op_key)
    nhe = speak.enroll(home, chain, dri_key, dri_passphrase, charter)
    chain.close()
    return {"home": str(home), "entity": charter["name"], "genesis_hash": g.hash,
            "nhe_identity": nhe["identity_key_hash"],
            "dri_fingerprint": crypto.fingerprint(payload["dri_pubkey"]),
            "operating_fingerprint": crypto.fingerprint(payload["operating_pubkey"]),
            "constitution_hash": s["constitution_hash"][:32] + "..."}
