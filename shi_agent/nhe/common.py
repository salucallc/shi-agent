# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/common.py - the pieces every NHE document in this package shares.

  * jcs(obj): RFC 8785 JSON Canonicalization Scheme, restricted to what the NHE data models use:
    objects, arrays, strings, integers, booleans and null. Floats are refused, never formatted, so no
    number serialization is left to chance (RFC 8785 section 3.2.2.3 would otherwise apply).
  * sha3_256 / sha256: raw digests; hexlower(b) for the lowercase hexadecimal the drafts use.
  * HybridKey / HybridPublic: the "ed25519+ml-dsa-65" signature suite, per draft-ruvalcaba-nhe-identity-00
    section 8 (classical composed with post-quantum). A hybrid signature verifies only if BOTH halves
    verify. A suite this package does not implement is refused, never skipped.
  * now_rfc3339(): RFC 3339 UTC with microseconds (identity-00 section 4.1 asks for sub-second precision).

Every choice here that a -00 draft leaves open is listed in docs/nhe/CHOICES.md.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SUITE = "ed25519+ml-dsa-65"
SUITES = (SUITE,)
ZERO32 = bytes(32)


class NHEError(ValueError):
    """A record, message or proof that does not conform. Always a refusal; never a default."""


# --------------------------------------------------------------------------- canonical JSON (RFC 8785)

def _check(obj, path="$"):
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, int):
        if abs(obj) > 2**53 - 1:
            raise NHEError(f"{path}: integer outside the I-JSON safe range")
        return
    if isinstance(obj, float):
        raise NHEError(f"{path}: floats are not used in NHE records; encode as a string or integer")
    if isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _check(v, f"{path}[{i}]")
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise NHEError(f"{path}: object keys must be strings")
            _check(v, f"{path}.{k}")
        return
    raise NHEError(f"{path}: {type(obj).__name__} has no JSON form")


def jcs(obj) -> bytes:
    """RFC 8785 for the restricted value set above: members sorted by UTF-16 code units, no
    insignificant whitespace, strings escaped minimally (json.dumps with ensure_ascii=False escapes
    exactly '"', '\\' and U+0000..U+001F, as RFC 8785 section 3.2.2.2 requires)."""
    _check(obj)

    def enc(v):
        if isinstance(v, dict):
            items = sorted(v.items(), key=lambda kv: kv[0].encode("utf-16-be"))
            return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + enc(x) for k, x in items) + "}"
        if isinstance(v, (list, tuple)):
            return "[" + ",".join(enc(x) for x in v) + "]"
        return json.dumps(v, ensure_ascii=False)
    return enc(obj).encode("utf-8")


def sha3_256(b: bytes) -> bytes:
    return hashlib.sha3_256(b).digest()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hexlower(b: bytes) -> str:
    return b.hex()


def unhex(s: str, n: int | None = None, what: str = "value") -> bytes:
    if not isinstance(s, str) or s != s.lower():
        raise NHEError(f"{what}: must be lowercase hexadecimal")
    try:
        b = bytes.fromhex(s)
    except ValueError:
        raise NHEError(f"{what}: not hexadecimal") from None
    if n is not None and len(b) != n:
        raise NHEError(f"{what}: expected {n} octets, got {len(b)}")
    return b


def now_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_rfc3339(s: str) -> datetime:
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise NHEError(f"timestamp {s!r} is not RFC 3339 UTC with sub-second precision") from None


# --------------------------------------------------------------------------- the hybrid signature suite

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


@dataclass(frozen=True)
class HybridPublic:
    ed25519: bytes      # 32 octets
    mldsa65: bytes      # 1952 octets

    def to_bytes(self) -> bytes:
        """Wire form: the suite name, a zero octet, the Ed25519 key, then the ML-DSA-65 key."""
        return SUITE.encode() + b"\x00" + self.ed25519 + self.mldsa65

    @classmethod
    def from_bytes(cls, b: bytes) -> "HybridPublic":
        name, sep, rest = b.partition(b"\x00")
        if not sep or name.decode(errors="replace") not in SUITES:
            raise NHEError(f"signature suite {name[:40]!r} is not implemented here")
        if len(rest) != 32 + 1952:
            raise NHEError("hybrid public key has the wrong length")
        return cls(rest[:32], rest[32:])

    def key_hash(self) -> bytes:
        """identity_key_hash: SHA3-256 over the wire form of the public key (identity-00 section 3)."""
        return sha3_256(self.to_bytes())

    def verify(self, sig: dict, msg: bytes) -> bool:
        """True only if both halves verify. A missing half, a wrong suite or bad hex is False."""
        try:
            if sig.get("suite") != SUITE:
                return False
            Ed25519PublicKey.from_public_bytes(self.ed25519).verify(unhex(sig["ed25519"], 64), msg)
            mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa65).verify(unhex(sig["ml-dsa-65"]), msg)
            return True
        except (InvalidSignature, NHEError, KeyError, TypeError, ValueError):
            return False


class HybridKey:
    """An identity key: Ed25519 composed with ML-DSA-65. Private material is two 32-octet seeds."""

    def __init__(self, ed: Ed25519PrivateKey, pq: "mldsa.MLDSA65PrivateKey"):
        self._ed, self._pq = ed, pq
        self.public = HybridPublic(ed.public_key().public_bytes(**_RAW), pq.public_key().public_bytes(**_RAW))

    @classmethod
    def generate(cls) -> "HybridKey":
        return cls(Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())

    @classmethod
    def from_seeds(cls, ed_seed: bytes, pq_seed: bytes) -> "HybridKey":
        return cls(Ed25519PrivateKey.from_private_bytes(ed_seed), mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed))

    def seeds(self) -> tuple[bytes, bytes]:
        raw = dict(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
                   encryption_algorithm=serialization.NoEncryption())
        return self._ed.private_bytes(**raw), self._pq.private_bytes(**raw)

    def sign(self, msg: bytes) -> dict:
        return {"suite": SUITE, "ed25519": hexlower(self._ed.sign(msg)), "ml-dsa-65": hexlower(self._pq.sign(msg))}
