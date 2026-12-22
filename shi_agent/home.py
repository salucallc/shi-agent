# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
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

import json
import os
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import constitution, crypto, models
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
        if m.get("max_tokens") not in (None, ""):
            models.parse_tokens(m["max_tokens"], f"model {m['name']} max_tokens")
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


HALT_REQUEST = "halt.request"


@dataclass
class Check:
    name: str
    ok: bool | None      # None = could not be checked, which is never a pass
    detail: str


def gate_report(home: Path, chain: Chain | None = None) -> tuple[list[Check], dict]:
    """Every boot-gate check, run without a private key and without writing. Returns the checks and
    what was learned (genesis payload, the charter, the DRI-signed hashes). Used by the boot gate and by
    the console, so the two can never disagree about what 'intact' means."""
    from . import seal as seal_mod
    home = Path(home)
    checks: list[Check] = []
    info: dict = {}
    missing = [f for f in ("chain.db", "seal.json", "charter.yaml") if not (home / f).exists()]
    if missing:
        checks.append(Check("home", False, f"not an entity home, or incomplete: missing {', '.join(missing)}"))
        return checks, info
    own = chain is None
    chain = chain or Chain(home / "chain.db", readonly=True)
    try:
        g = chain.genesis()
        if g is None:
            checks.append(Check("genesis", False, "no genesis block"))
            return checks, info
        gp = g.payload
        info["genesis"] = gp
        dri_pub, op_pub = gp["dri_pubkey"], gp["operating_pubkey"]
        ok, msg = chain.verify(allowed_signers={dri_pub, op_pub}, dri_pub=dri_pub)
        checks.append(Check("chain", ok, msg))
        checks.append(Check("genesis signer", g.signer == dri_pub,
                            "block 0 signed by the DRI" if g.signer == dri_pub else "genesis was not signed by the DRI"))
        try:
            s = seal_mod.load(home / "seal.json")
            ok, msg = seal_mod.verify(s)
            info["seal"] = s
            checks.append(Check("constitution seal", ok, msg))
            bound = gp["constitution_hash"] == s["constitution_hash"] and s["retire_pubkey"] == gp["retire_pubkey"]
            checks.append(Check("genesis binds the seal", bound,
                                "genesis binds this seal" if bound else "genesis does not bind this seal"))
        except Exception as exc:
            checks.append(Check("constitution seal", None, f"could not read the seal: {exc}"))
        want_code, want_charter, bad_amend = gp["code_hash"], gp["charter_hash"], None
        for b in chain.blocks(kind="amend"):
            if b.signer != dri_pub:
                bad_amend = b.seq
                break
            want_code = b.payload.get("code_hash", want_code)
            want_charter = b.payload.get("charter_hash", want_charter)
        checks.append(Check("amendments", bad_amend is None,
                            "every amendment signed by the DRI" if bad_amend is None
                            else f"amend block {bad_amend} not signed by the DRI"))
        info["code_hash_signed"], info["charter_hash_signed"] = want_code, want_charter
        code_now = code_hash()
        checks.append(Check("code", code_now == want_code,
                            "the agent's code is what the DRI last signed" if code_now == want_code else
                            "the agent's code differs from what the DRI last signed (run `shi-agent amend "
                            "--code` if you, the DRI, changed it)"))
        try:
            charter = load_charter(home / "charter.yaml")
            info["charter"] = charter
            same = charter_hash(charter) == want_charter
            checks.append(Check("charter", same, "charter.yaml is what the DRI last signed" if same else
                                "charter.yaml differs from what the DRI last signed (run `shi-agent amend "
                                "--charter`)"))
        except Exception as exc:
            checks.append(Check("charter", None, f"could not read the charter: {exc}"))
        halts, resumes = chain.blocks(kind="halt"), chain.blocks(kind="resume")
        halted = bool(halts) and (not resumes or resumes[-1].seq < halts[-1].seq)
        info["halted"] = halts[-1] if halted else None
        checks.append(Check("halt", not halted, "not halted" if not halted else
                            f"halted at block {halts[-1].seq} ({halts[-1].payload.get('reason')}); "
                            "the DRI must review and run `shi-agent resume`"))
        info["halt_requested"] = (home / HALT_REQUEST).exists()
        from . import speak
        nhe = speak.status(home, chain)
        info["nhe"] = nhe
        for name, ok, detail in nhe.checks:
            checks.append(Check(name, ok, detail))
    finally:
        if own:
            chain.close()
    return checks, info


def private_dir(home: Path) -> None:
    """The home holds every conversation: on Linux and macOS, owner-only (0700), whatever the umask.
    Windows homes sit under the user's profile, which other users cannot read by default."""
    if os.name == "posix" and Path(home).is_dir():
        os.chmod(home, 0o700)


def open_entity(home: Path) -> Entity:
    """The boot gate. Every check must pass; anything that cannot be checked is a refusal."""
    home = Path(home)
    private_dir(home)
    if not (home / "keys/operating.pem").exists():
        raise Halt(f"not an entity home, or incomplete: {home / 'keys/operating.pem'} is missing")
    chain = Chain(home / "chain.db") if (home / "chain.db").exists() else None
    if chain is None:
        raise Halt(f"not an entity home, or incomplete: {home / 'chain.db'} is missing")
    checks, info = gate_report(home, chain)
    for c in checks:
        if c.ok is not True:
            raise Halt(f"{c.name}: {c.detail}")
    gp = info["genesis"]
    op_key = crypto.load_key(home / "keys/operating.pem")
    if crypto.pub_hex(op_key) != gp["operating_pubkey"]:
        raise Halt("operating key does not match genesis")
    ent = Entity(home, chain, info["charter"], op_key, gp, gp["dri_pubkey"], gp["operating_pubkey"])
    consume_halt_request(ent)
    return ent


def consume_halt_request(ent: "Entity") -> None:
    """A halt the DRI asked for from the console. The console cannot sign anything, so it leaves a
    request; the entity itself writes and signs the halt block, then stops. Same split as the salucaos
    console's release valve."""
    req = Path(ent.home) / HALT_REQUEST
    if not req.exists():
        return
    try:
        body = json.loads(req.read_text(encoding="utf-8"))
    except Exception:
        body = {"reason": "unreadable halt request (treated as a halt)"}
    b = ent.chain.append("halt", {"reason": "the DRI requested a halt from the console: "
                                  + str(body.get("reason", ""))[:500],
                                  "requested_at": body.get("requested_at"), "source": "console"},
                         ent.operating_key)
    req.rename(req.with_name(f"{HALT_REQUEST}.done-{b.seq}"))
    raise Halt(f"halted at block {b.seq} at the DRI's request; review, then run `shi-agent resume`")


PRECEDENCE = ("The 12 SHI core principles are sealed and non-negotiable. They always apply and come first. "
              "Charter principles are additions by the DRI: where one conflicts with a core principle, the core "
              "principle wins, and acting on the charter principle against it is a breach of that core principle.")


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
