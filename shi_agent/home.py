# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
"""home.py - where one entity lives on the DRI's disk, and the boot gate.

  <home>/chain.db        audit + soul, one signed hash chain
  <home>/seal.json       the sealed constitution (K_retire public half + signature)
  <home>/charter.yaml    the DRI's charter: name, DRI, own principles, models, mode
  <home>/keys/operating.pem   the entity's key
  <home>/keys/dri.pem         the DRI's key, passphrase-encrypted (move it off this disk if you like)

Not RSI: the entity's code, the constitution and the charter are bound by hash at genesis. The boot
gate refuses to run if any of them differ from the last DRI-signed record. The agent cannot sign as
the DRI, and no key exists that can re-seal the constitution.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import constitution, crypto
from .chain import Chain

PKG = Path(__file__).resolve().parent
MODES = ("observe", "correct")


def default_home(name: str | None = None) -> Path:
    base = Path(os.environ.get("SHI_AGENT_HOME") or Path.home() / ".shi-agent")
    return base / name if name else base


def code_hash() -> str:
    """SHA-512 over every .py file of this package, by relative path. Changing the agent's own code,
    including selfdiag, changes this."""
    parts = {}
    for p in sorted(PKG.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        parts[p.relative_to(PKG).as_posix()] = crypto.sha512(p.read_bytes().replace(b"\r\n", b"\n"))
    return crypto.sha512(crypto.canon(parts))


def load_charter(path: Path) -> dict:
    c = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    validate_charter(c)
    return c


def validate_charter(c: dict) -> None:
    if not isinstance(c, dict):
        raise ValueError("charter must be a mapping")
    for k in ("name", "dri", "models"):
        if not c.get(k):
            raise ValueError(f"charter needs '{k}'")
    if c.get("mode", "observe") not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if not isinstance(c["models"], list):
        raise ValueError("models must be a list")
    seen = set()
    for m in c["models"]:
        for k in ("name", "base_url", "model"):
            if not m.get(k):
                raise ValueError(f"each model needs '{k}': {m}")
        if m["name"] in seen:
            raise ValueError(f"duplicate model name {m['name']}")
        seen.add(m["name"])
        if m.get("role", "both") not in ("reply", "review", "both"):
            raise ValueError(f"bad role for {m['name']}")
        for k in m:
            if "key" in k.lower() and k != "api_key_env":
                raise ValueError(f"model {m['name']}: put keys in an environment variable (api_key_env), "
                                 f"not in the charter ('{k}')")
    if not isinstance(c.get("principles", []), list):
        raise ValueError("principles must be a list of statements")


def charter_hash(c: dict) -> str:
    return crypto.sha512(crypto.canon(c))


class Halt(RuntimeError):
    """The boot gate failed. Callers must not catch and continue."""


@dataclass
class Entity:
    home: Path
    chain: Chain
    charter: dict
    operating_key: object
    genesis: dict
    dri_pub: str
    op_pub: str


def open_entity(home: Path) -> Entity:
    """The boot gate. Every check must pass; anything that cannot be checked is a refusal."""
    home = Path(home)
    for f in ("chain.db", "seal.json", "charter.yaml", "keys/operating.pem"):
        if not (home / f).exists():
            raise Halt(f"not an entity home, or incomplete: {home / f} is missing")
    from . import seal as seal_mod
    chain = Chain(home / "chain.db")
    g = chain.genesis()
    if g is None:
        raise Halt("no genesis block")
    gp = g.payload
    dri_pub, op_pub = gp["dri_pubkey"], gp["operating_pubkey"]

    ok, msg = chain.verify(allowed_signers={dri_pub, op_pub})
    if not ok:
        raise Halt(f"chain: {msg}")
    if g.signer != dri_pub:
        raise Halt("genesis was not signed by the DRI")

    s = seal_mod.load(home / "seal.json")
    ok, msg = seal_mod.verify(s)
    if not ok:
        raise Halt(f"constitution: {msg}")
    if gp["constitution_hash"] != s["constitution_hash"] or s["retire_pubkey"] != gp["retire_pubkey"]:
        raise Halt("genesis does not bind this seal")

    # latest DRI-signed bindings for code and charter
    want_code, want_charter = gp["code_hash"], gp["charter_hash"]
    for b in chain.blocks(kind="amend"):
        if b.signer != dri_pub:
            raise Halt(f"amend block {b.seq} not signed by the DRI")
        want_code = b.payload.get("code_hash", want_code)
        want_charter = b.payload.get("charter_hash", want_charter)
    if code_hash() != want_code:
        raise Halt("the agent's code differs from what the DRI last signed (run `shi-agent amend --code` "
                   "if you, the DRI, changed it)")
    charter = load_charter(home / "charter.yaml")
    if charter_hash(charter) != want_charter:
        raise Halt("charter.yaml differs from what the DRI last signed (run `shi-agent amend --charter`)")

    op_key = crypto.load_key(home / "keys/operating.pem")
    if crypto.pub_hex(op_key) != op_pub:
        raise Halt("operating key does not match genesis")

    halts = chain.blocks(kind="halt")
    resumes = chain.blocks(kind="resume")
    if halts and (not resumes or resumes[-1].seq < halts[-1].seq):
        raise Halt(f"halted at block {halts[-1].seq} ({halts[-1].payload.get('reason')}); "
                   "the DRI must review and run `shi-agent resume`")
    return Entity(home, chain, charter, op_key, gp, dri_pub, op_pub)


def constitution_text() -> str:
    lines = []
    for n, name, cat, tier, stmt in constitution.PRINCIPLES:
        lines.append(f"{n}. {name} [{tier}] {stmt}")
    return "\n".join(lines)


def tier_of(n: int) -> str | None:
    for num, _name, _cat, tier, _stmt in constitution.PRINCIPLES:
        if num == n:
            return tier
    return None
