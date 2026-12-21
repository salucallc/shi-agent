# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/identity.py - draft-ruvalcaba-nhe-identity-00 (NHE Identity), revision -00.

What this module implements, by section of the draft:

  * 4.1  IdentityRecord: the five-member record, its canonical serialization (fixed member order,
         binary fields as lowercase hexadecimal) and its signing input (the first four members).
  * 4.2  genesis() and append(): the 32-zero-octet genesis sentinel and the SHA3-256 linkage rule.
         find_forks(): the no-fork property over any collection of records.
  * 4.3  verify_chain() / inspect_chain(): signature, linkage and no-fork checks in one O(n) pass,
         from genesis or from a trusted checkpoint.
  * 5    ProofOfControlVerifier and prove_control(): nonce plus monotonic freshness counter.
  * 6    ProfileCommitment, CapabilityAttestation and verify_capability(): an optional capability
         attestation built from a salted-leaf Merkle tree (RFC 9162 tree shape, SHA3-256) whose root is
         the profile_hash committed in the chain.
  * 8    Only the suites in common.SUITES are accepted; any other suite is refused.
  * 9    revoke(): a terminal revocation record signed by an operator key, recognised by verifiers
         that hold that operator's public key.

Section 7 (hardware-rooted genesis attestation) is not implemented; see docs/nhe/identity.md.
Every choice made where the draft is silent is listed in docs/nhe/identity.md with its section.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from .common import (
    SUITES,
    ZERO32,
    HybridKey,
    HybridPublic,
    NHEError,
    hexlower,
    jcs,
    now_rfc3339,
    parse_rfc3339,
    sha3_256,
    unhex,
)

DRAFT = "draft-ruvalcaba-nhe-identity-00"

#: Section 4.1: the record members, in the fixed order of the draft.
RECORD_FIELDS = ("identity_key_hash", "profile_hash", "prior_record_hash", "timestamp", "signature")
#: Section 4.1: "signature : identity-key signature over the above".
SIGNED_FIELDS = RECORD_FIELDS[:4]
#: Section 4.2: "a sentinel of 32 zero octets".
GENESIS_SENTINEL = ZERO32
#: Section 9: "marking the identity or a key as revoked".
REVOCATION_SCOPES = ("identity", "key")

_PROOF_PURPOSE = DRAFT + "/proof-of-control"
_REVOCATION_TYPE = DRAFT + "/revocation"


class IdentityRevoked(NHEError):
    """Section 9: the chain ends in a valid revocation record. The identity is invalid."""


# --------------------------------------------------------------------------- canonical form (4.1)

def _fixed_order(pairs: Sequence[tuple[str, object]]) -> bytes:
    """A JSON object whose members appear in the order given (section 4.1 "in the fixed order
    shown"), with every value in RFC 8785 form and no insignificant whitespace."""
    parts = []
    for k, v in pairs:
        parts.append(json.dumps(k, ensure_ascii=False) + ":" + jcs(v).decode("utf-8"))
    return ("{" + ",".join(parts) + "}").encode("utf-8")


def _check_signature_shape(sig) -> dict:
    if not isinstance(sig, dict):
        raise NHEError("signature: must be an object")
    suite = sig.get("suite")
    if suite not in SUITES:
        # Section 8: "a verifier MUST reject records using a suite it does not implement".
        raise NHEError(f"signature suite {suite!r} is not implemented here")
    for k, v in sig.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise NHEError("signature: members must be strings")
        if k != "suite":
            unhex(v, what=f"signature.{k}")
    return dict(sig)


@dataclass(frozen=True)
class IdentityRecord:
    """One identity record (section 4.1). Binary members are held as bytes."""

    identity_key_hash: bytes
    profile_hash: bytes
    prior_record_hash: bytes
    timestamp: str
    signature: dict = field(compare=True)

    def __post_init__(self):
        for name in ("identity_key_hash", "profile_hash", "prior_record_hash"):
            v = getattr(self, name)
            if not isinstance(v, (bytes, bytearray)) or len(v) != 32:
                raise NHEError(f"{name}: must be 32 octets")
            object.__setattr__(self, name, bytes(v))
        parse_rfc3339(self.timestamp)
        object.__setattr__(self, "signature", _check_signature_shape(self.signature))

    @property
    def is_genesis(self) -> bool:
        return self.prior_record_hash == GENESIS_SENTINEL

    def signing_input(self) -> bytes:
        return _signing_input(self.identity_key_hash, self.profile_hash, self.prior_record_hash, self.timestamp)

    def canonical(self) -> bytes:
        """Section 4.1: the canonical serialization, used for linkage and for transport."""
        return _fixed_order([
            ("identity_key_hash", hexlower(self.identity_key_hash)),
            ("profile_hash", hexlower(self.profile_hash)),
            ("prior_record_hash", hexlower(self.prior_record_hash)),
            ("timestamp", self.timestamp),
            ("signature", self.signature),
        ])

    def record_hash(self) -> bytes:
        """Section 4.2: SHA3-256 of the canonical serialization."""
        return sha3_256(self.canonical())

    def to_dict(self) -> dict:
        return json.loads(self.canonical())

    @classmethod
    def from_dict(cls, d: dict) -> "IdentityRecord":
        if not isinstance(d, dict) or tuple(d.keys()) != RECORD_FIELDS:
            raise NHEError(f"record: members must be exactly {RECORD_FIELDS} in that order")
        return cls(
            unhex(d["identity_key_hash"], 32, "identity_key_hash"),
            unhex(d["profile_hash"], 32, "profile_hash"),
            unhex(d["prior_record_hash"], 32, "prior_record_hash"),
            d["timestamp"] if isinstance(d["timestamp"], str) else _bad("timestamp: must be a string"),
            d["signature"],
        )

    @classmethod
    def from_canonical(cls, b: bytes) -> "IdentityRecord":
        """Parse a transported record and refuse anything that is not byte-identical to its own
        canonical form (section 4.1 "MUST be deterministic")."""
        try:
            d = json.loads(b.decode("utf-8"), object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise NHEError(f"record: not JSON ({e})") from None
        rec = cls.from_dict(d)
        if rec.canonical() != b:
            raise NHEError("record: not in canonical form")
        return rec


def _bad(msg):
    raise NHEError(msg)


def _no_duplicates(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise NHEError(f"record: duplicate member {k!r}")
        d[k] = v
    return d


def _signing_input(ikh: bytes, profile_hash: bytes, prior: bytes, timestamp: str) -> bytes:
    return _fixed_order([
        ("identity_key_hash", hexlower(ikh)),
        ("profile_hash", hexlower(profile_hash)),
        ("prior_record_hash", hexlower(prior)),
        ("timestamp", timestamp),
    ])


def _verify_sig(public: HybridPublic, sig: dict, msg: bytes) -> bool:
    _check_signature_shape(sig)
    return public.verify(sig, msg)


# --------------------------------------------------------------------------- building a chain (4.2, 9)

def profile_digest(profile: dict) -> bytes:
    """A plain profile_hash: SHA3-256 of the RFC 8785 form of the profile. Use ProfileCommitment
    instead when the profile is guessable or when section 6 attestation is wanted."""
    if not isinstance(profile, dict):
        raise NHEError("configuration profile: must be an object")
    return sha3_256(jcs(profile))


def _new_record(signer: HybridKey, ikh: bytes, profile_hash: bytes, prior: bytes, timestamp: str) -> IdentityRecord:
    if not isinstance(profile_hash, (bytes, bytearray)) or len(profile_hash) != 32:
        raise NHEError("profile_hash: must be 32 octets")
    parse_rfc3339(timestamp)
    sig = signer.sign(_signing_input(ikh, bytes(profile_hash), prior, timestamp))
    return IdentityRecord(ikh, bytes(profile_hash), prior, timestamp, sig)


def genesis(key: HybridKey, profile_hash: bytes, *, timestamp: str | None = None) -> IdentityRecord:
    """Section 4.2: the first record, whose prior_record_hash is the 32-zero-octet sentinel."""
    return _new_record(key, key.public.key_hash(), profile_hash, GENESIS_SENTINEL, timestamp or now_rfc3339())


def _next_timestamp(prior: IdentityRecord, timestamp: str | None) -> str:
    ts = timestamp or now_rfc3339()
    if parse_rfc3339(ts) < parse_rfc3339(prior.timestamp):
        raise NHEError("timestamp: earlier than the predecessor's")
    return ts


def append(key: HybridKey, prior: IdentityRecord, profile_hash: bytes, *, timestamp: str | None = None) -> IdentityRecord:
    """Section 4.2: a configuration change, recorded as a new record linked to its predecessor."""
    ikh = key.public.key_hash()
    if ikh != prior.identity_key_hash:
        raise NHEError("append: the key does not match the chain's identity_key_hash")
    return _new_record(key, ikh, profile_hash, prior.record_hash(), _next_timestamp(prior, timestamp))


def revocation_marker(identity_key_hash: bytes, operator: HybridPublic, scope: str) -> bytes:
    """Section 9: the profile_hash value that marks a record as a revocation. It is the SHA3-256 of
    a fixed statement naming the scope, the revoked identity and the operator, so a verifier that
    knows the operator's public key can recognise it without any extra member in the record."""
    if scope not in REVOCATION_SCOPES:
        raise NHEError(f"revocation scope {scope!r} is not one of {REVOCATION_SCOPES}")
    return sha3_256(jcs({
        "type": _REVOCATION_TYPE,
        "scope": scope,
        "identity_key_hash": hexlower(identity_key_hash),
        "operator_key_hash": hexlower(operator.key_hash()),
    }))


def revoke(operator_key: HybridKey, head: IdentityRecord, *, scope: str, timestamp: str | None = None) -> IdentityRecord:
    """Section 9: a terminal record marking the identity (or its key) revoked, signed by the operator."""
    marker = revocation_marker(head.identity_key_hash, operator_key.public, scope)
    return _new_record(operator_key, head.identity_key_hash, marker, head.record_hash(), _next_timestamp(head, timestamp))


# --------------------------------------------------------------------------- verification (4.3)

def find_forks(records: Iterable[IdentityRecord]) -> list[tuple[IdentityRecord, IdentityRecord]]:
    """Section 4.2 no-fork property: every pair of distinct records sharing one
    (identity_key_hash, prior_record_hash) pair."""
    seen: dict[tuple[bytes, bytes], tuple[bytes, IdentityRecord]] = {}
    forks = []
    for r in records:
        k = (r.identity_key_hash, r.prior_record_hash)
        h = r.record_hash()
        if k in seen and seen[k][0] != h:
            forks.append((seen[k][1], r))
        else:
            seen.setdefault(k, (h, r))
    return forks


@dataclass(frozen=True)
class ChainView:
    """What a verified chain establishes."""

    identity_key_hash: bytes
    length: int
    head: IdentityRecord          # the last record (the revocation record when revoked)
    head_hash: bytes
    current: IdentityRecord       # the last record signed by the identity key
    revoked: bool
    revocation_scope: str | None = None
    revoked_by: bytes | None = None   # operator key hash


def inspect_chain(records: Sequence[IdentityRecord], public: HybridPublic, *,
                  operators: Iterable[HybridPublic], observed: Iterable[IdentityRecord] = (),
                  checkpoint: bytes | None = None) -> ChainView:
    """Section 4.3, for auditors: verify the chain and report revocation instead of raising on it.

    records     the chain in insertion order, from genesis or from just after `checkpoint`.
    public      the identity public key; its hash must equal every record's identity_key_hash.
    operators   operator public keys whose revocation records this verifier honours (section 9).
    observed    other records the verifier knows of (from a registry, an operator, a peer). They are
                used for the no-fork check and to detect a presented chain that stops short of a
                record that extends it.
    checkpoint  a trusted record hash; the first presented record must link to it.
    """
    records = list(records)
    if not records:
        raise NHEError("chain: empty")
    if not isinstance(public, HybridPublic):
        raise NHEError("chain: the identity public key is required")
    ikh = public.key_hash()
    markers: dict[bytes, tuple[HybridPublic, str]] = {}
    for op in operators:
        if not isinstance(op, HybridPublic):
            raise NHEError("operators: must be HybridPublic keys")
        for scope in REVOCATION_SCOPES:
            markers[revocation_marker(ikh, op, scope)] = (op, scope)

    if checkpoint is None:
        expected_prior = GENESIS_SENTINEL
    else:
        if not isinstance(checkpoint, (bytes, bytearray)) or len(checkpoint) != 32 or checkpoint == GENESIS_SENTINEL:
            raise NHEError("checkpoint: must be the 32-octet hash of a trusted record")
        expected_prior = bytes(checkpoint)

    prev_ts = None
    current = None
    revoked = None   # (scope, operator key hash) once a revocation record is seen
    head_hash = None
    for i, r in enumerate(records):
        if not isinstance(r, IdentityRecord):
            raise NHEError(f"record {i}: not an IdentityRecord")
        if revoked is not None:
            raise NHEError(f"record {i}: follows a terminal revocation record")
        if r.identity_key_hash != ikh:
            raise NHEError(f"record {i}: identity_key_hash does not match the identity public key")
        # (b) linkage, and the genesis sentinel for the first record.
        if r.prior_record_hash != expected_prior:
            raise NHEError(f"record {i}: prior_record_hash does not match its predecessor")
        ts = parse_rfc3339(r.timestamp)
        if prev_ts is not None and ts < prev_ts:
            raise NHEError(f"record {i}: timestamp earlier than its predecessor's")
        # (a) signature: the identity key, or an honoured operator key for a revocation record.
        msg = r.signing_input()
        if r.profile_hash in markers:
            op, scope = markers[r.profile_hash]
            if not _verify_sig(op, r.signature, msg):
                raise NHEError(f"record {i}: revocation record not signed by its operator")
            revoked = (scope, op.key_hash())
        else:
            if not _verify_sig(public, r.signature, msg):
                raise NHEError(f"record {i}: signature does not verify against the identity key")
            current = r
        head_hash = r.record_hash()
        expected_prior = head_hash
        prev_ts = ts

    if current is None:
        raise NHEError("chain: no record signed by the identity key")

    # (c) no-fork, over the presented records and everything else the verifier has observed.
    own = [o for o in observed if isinstance(o, IdentityRecord) and o.identity_key_hash == ikh]
    forks = find_forks(records + own)
    if forks:
        raise NHEError("chain: fork detected, two records claim the same predecessor")

    head = records[-1]
    for o in own:
        if o.prior_record_hash == head_hash:
            # The presented chain stops short of a record the verifier knows about.
            if revoked is None and o.profile_hash in markers:
                op, scope = markers[o.profile_hash]
                if _verify_sig(op, o.signature, o.signing_input()):
                    return ChainView(ikh, len(records) + 1, o, o.record_hash(), current, True, scope, op.key_hash())
            raise NHEError("chain: not current, a known record extends the presented head")

    if revoked is not None:
        return ChainView(ikh, len(records), head, head_hash, current, True, revoked[0], revoked[1])
    return ChainView(ikh, len(records), head, head_hash, current, False)


def verify_chain(records: Sequence[IdentityRecord], public: HybridPublic, *,
                 operators: Iterable[HybridPublic], observed: Iterable[IdentityRecord] = (),
                 checkpoint: bytes | None = None) -> ChainView:
    """Section 4.3 plus section 9: as inspect_chain, but a revoked identity raises IdentityRevoked."""
    view = inspect_chain(records, public, operators=operators, observed=observed, checkpoint=checkpoint)
    if view.revoked:
        raise IdentityRevoked(f"identity revoked (scope {view.revocation_scope}) by operator "
                              f"{hexlower(view.revoked_by)}")
    return view


# --------------------------------------------------------------------------- proof of control (5)

@dataclass(frozen=True)
class Challenge:
    nonce: bytes
    counter: int

    def to_dict(self) -> dict:
        return {"nonce": hexlower(self.nonce), "counter": self.counter}


@dataclass(frozen=True)
class ProofResponse:
    identity_key_hash: bytes
    nonce: bytes
    counter: int
    prior_record_hash: bytes
    signature: dict

    def to_dict(self) -> dict:
        return {
            "identity_key_hash": hexlower(self.identity_key_hash),
            "nonce": hexlower(self.nonce),
            "counter": self.counter,
            "prior_record_hash": hexlower(self.prior_record_hash),
            "signature": dict(self.signature),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ProofResponse":
        want = {"identity_key_hash", "nonce", "counter", "prior_record_hash", "signature"}
        if not isinstance(d, dict) or set(d) != want:
            raise NHEError(f"proof response: members must be exactly {sorted(want)}")
        if not isinstance(d["counter"], int) or isinstance(d["counter"], bool):
            raise NHEError("proof response: counter must be an integer")
        return cls(unhex(d["identity_key_hash"], 32, "identity_key_hash"), unhex(d["nonce"], 32, "nonce"),
                   d["counter"], unhex(d["prior_record_hash"], 32, "prior_record_hash"),
                   _check_signature_shape(d["signature"]))


def proof_signing_input(identity_key_hash: bytes, nonce: bytes, counter: int, prior_record_hash: bytes) -> bytes:
    """Section 5: what the entity signs, the challenge together with its current record's
    prior_record_hash, plus a purpose string and the identity_key_hash so that no record signing
    input can ever be confused with a proof."""
    return jcs({
        "purpose": _PROOF_PURPOSE,
        "identity_key_hash": hexlower(identity_key_hash),
        "nonce": hexlower(nonce),
        "counter": counter,
        "prior_record_hash": hexlower(prior_record_hash),
    })


def prove_control(key: HybridKey, challenge: Challenge, current: IdentityRecord) -> ProofResponse:
    """Section 5, entity side: sign the challenge with the identity key."""
    ikh = key.public.key_hash()
    if ikh != current.identity_key_hash:
        raise NHEError("prove_control: the key does not match the record's identity_key_hash")
    sig = key.sign(proof_signing_input(ikh, challenge.nonce, challenge.counter, current.prior_record_hash))
    return ProofResponse(ikh, challenge.nonce, challenge.counter, current.prior_record_hash, sig)


class ProofOfControlVerifier:
    """Section 5, verifier side. Issues challenges with a 32-octet random nonce and a strictly
    increasing counter, and accepts a response only once, only for a challenge it issued, and only
    if its counter is above every counter it has accepted before (section 11 "monotonic freshness").

    State lives in memory. To survive a restart, persist `next_counter` and pass it back in; any
    challenge outstanding at the restart is forgotten, so its response is refused."""

    def __init__(self, *, next_counter: int):
        if not isinstance(next_counter, int) or isinstance(next_counter, bool) or next_counter < 0:
            raise NHEError("next_counter: must be a non-negative integer")
        self.next_counter = next_counter
        self._high_water = next_counter - 1
        self._outstanding: dict[int, bytes] = {}

    def issue(self) -> Challenge:
        c = Challenge(secrets.token_bytes(32), self.next_counter)
        self._outstanding[c.counter] = c.nonce
        self.next_counter += 1
        return c

    def verify(self, response: ProofResponse, records: Sequence[IdentityRecord], public: HybridPublic, *,
               operators: Iterable[HybridPublic], high_value: bool, revocation_status_known: bool,
               observed: Iterable[IdentityRecord] = (), checkpoint: bytes | None = None) -> ChainView:
        """Accept or raise. `high_value` and `revocation_status_known` are required: section 11 says a
        verifier that cannot learn revocation status MUST treat the identity as untrusted for
        high-value actions, and only the caller knows whether its `observed` records are current."""
        if not isinstance(response, ProofResponse):
            raise NHEError("proof: not a ProofResponse")
        # One shot: a presented challenge is consumed whatever the outcome.
        nonce = self._outstanding.pop(response.counter, None)
        if nonce is None:
            raise NHEError("proof: counter was not issued by this verifier, or was already used")
        if not secrets.compare_digest(nonce, response.nonce):
            raise NHEError("proof: nonce does not match the challenge")
        if response.counter <= self._high_water:
            raise NHEError("proof: freshness counter is not above every counter already accepted")
        view = verify_chain(records, public, operators=operators, observed=observed, checkpoint=checkpoint)
        if high_value and not revocation_status_known:
            raise NHEError("proof: revocation status unknown, refused for a high-value action")
        if response.identity_key_hash != view.identity_key_hash:
            raise NHEError("proof: identity_key_hash does not match the presented chain")
        if response.prior_record_hash != view.head.prior_record_hash:
            raise NHEError("proof: prior_record_hash does not match the chain's current record")
        msg = proof_signing_input(response.identity_key_hash, response.nonce, response.counter,
                                  response.prior_record_hash)
        if not _verify_sig(public, response.signature, msg):
            raise NHEError("proof: signature does not verify against the identity key")
        self._high_water = response.counter
        return view


# --------------------------------------------------------------------------- capability attestation (6)

_LEAF, _NODE = b"\x00", b"\x01"


def _leaf_hash(leaf_input: bytes) -> bytes:
    return sha3_256(_LEAF + leaf_input)


def _node_hash(left: bytes, right: bytes) -> bytes:
    return sha3_256(_NODE + left + right)


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _mth(leaves: Sequence[bytes]) -> bytes:
    """RFC 9162 section 2.1.1 Merkle Tree Hash over leaf hashes, with SHA3-256."""
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def _path(m: int, leaves: Sequence[bytes]) -> list[bytes]:
    """RFC 9162 section 2.1.3.1 inclusion path."""
    n = len(leaves)
    if n == 1:
        return []
    k = _split(n)
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


def _verify_inclusion(leaf_index: int, tree_size: int, leaf: bytes, path: Sequence[bytes], root: bytes) -> bool:
    """RFC 9162 section 2.1.3.2 inclusion verification."""
    if not (0 <= leaf_index < tree_size):
        return False
    fn, sn, r = leaf_index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and secrets.compare_digest(r, root)


def capability_leaf_input(name: str, salt: bytes) -> bytes:
    return jcs({"kind": "capability", "name": name, "salt": hexlower(salt)})


def remainder_leaf_input(rest: dict, salt: bytes) -> bytes:
    return jcs({"kind": "remainder", "profile": rest, "salt": hexlower(salt)})


class ProfileCommitment:
    """A configuration profile committed as a salted-leaf Merkle tree (section 6).

    The profile is a JSON object with a "capabilities" member: a list of distinct non-empty strings.
    Each capability is one leaf; everything else in the profile is one "remainder" leaf. Every leaf
    carries its own 32-octet random salt, so a revealed leaf says nothing about its siblings. Leaves
    are ordered by leaf hash, so a leaf's position says nothing about its name. The root is the
    profile_hash to put in the identity record. Keep the salts with the profile: without them the
    root cannot be recomputed and nothing can be attested."""

    def __init__(self, profile: dict, salts: dict[str, bytes]):
        if not isinstance(profile, dict):
            raise NHEError("configuration profile: must be an object")
        caps = profile.get("capabilities")
        if not isinstance(caps, list) or not all(isinstance(c, str) and c for c in caps):
            raise NHEError("configuration profile: 'capabilities' must be a list of non-empty strings")
        if len(set(caps)) != len(caps):
            raise NHEError("configuration profile: capabilities must be distinct")
        want = {"remainder"} | {"capability:" + c for c in caps}
        if not isinstance(salts, dict) or set(salts) != want:
            raise NHEError("salts: need exactly one per capability plus one for the remainder")
        for k, s in salts.items():
            if not isinstance(s, (bytes, bytearray)) or len(s) != 32:
                raise NHEError(f"salts[{k!r}]: must be 32 octets")
        self.profile = json.loads(jcs(profile))
        self.salts = {k: bytes(v) for k, v in salts.items()}
        rest = {k: v for k, v in self.profile.items() if k != "capabilities"}
        labelled = [(_leaf_hash(capability_leaf_input(c, self.salts["capability:" + c])), "capability:" + c)
                    for c in caps]
        labelled.append((_leaf_hash(remainder_leaf_input(rest, self.salts["remainder"])), "remainder"))
        labelled.sort()
        self._leaves = [h for h, _ in labelled]
        self._index = {label: i for i, (_, label) in enumerate(labelled)}
        self.profile_hash = _mth(self._leaves)

    @classmethod
    def create(cls, profile: dict) -> "ProfileCommitment":
        caps = profile.get("capabilities") if isinstance(profile, dict) else None
        if not isinstance(caps, list):
            raise NHEError("configuration profile: 'capabilities' must be a list of non-empty strings")
        salts = {"remainder": secrets.token_bytes(32)}
        for c in caps:
            salts["capability:" + str(c)] = secrets.token_bytes(32)
        return cls(profile, salts)

    def attest(self, capability: str) -> "CapabilityAttestation":
        label = "capability:" + capability if isinstance(capability, str) else None
        if label not in self._index:
            raise NHEError(f"capability {capability!r} is not in this profile")
        i = self._index[label]
        return CapabilityAttestation(self.profile_hash, capability, self.salts[label], i,
                                     len(self._leaves), tuple(_path(i, self._leaves)))


@dataclass(frozen=True)
class CapabilityAttestation:
    profile_hash: bytes
    capability: str
    salt: bytes
    leaf_index: int
    tree_size: int
    path: tuple[bytes, ...]

    def to_dict(self) -> dict:
        return {"profile_hash": hexlower(self.profile_hash), "capability": self.capability,
                "salt": hexlower(self.salt), "leaf_index": self.leaf_index, "tree_size": self.tree_size,
                "path": [hexlower(p) for p in self.path]}

    @classmethod
    def from_dict(cls, d: dict) -> "CapabilityAttestation":
        want = {"profile_hash", "capability", "salt", "leaf_index", "tree_size", "path"}
        if not isinstance(d, dict) or set(d) != want:
            raise NHEError(f"capability attestation: members must be exactly {sorted(want)}")
        for k in ("leaf_index", "tree_size"):
            if not isinstance(d[k], int) or isinstance(d[k], bool):
                raise NHEError(f"capability attestation: {k} must be an integer")
        if not isinstance(d["capability"], str) or not isinstance(d["path"], list):
            raise NHEError("capability attestation: malformed")
        return cls(unhex(d["profile_hash"], 32, "profile_hash"), d["capability"], unhex(d["salt"], 32, "salt"),
                   d["leaf_index"], d["tree_size"], tuple(unhex(p, 32, "path") for p in d["path"]))


def verify_capability(att: CapabilityAttestation, records: Sequence[IdentityRecord], public: HybridPublic, *,
                      operators: Iterable[HybridPublic], observed: Iterable[IdentityRecord] = (),
                      checkpoint: bytes | None = None) -> ChainView:
    """Section 6: accept only if the chain verifies and is not revoked, the attested profile_hash is the
    one in the chain's current record (signed by the identity key), and the capability leaf is
    included under it."""
    if not isinstance(att, CapabilityAttestation):
        raise NHEError("capability attestation: wrong type")
    view = verify_chain(records, public, operators=operators, observed=observed, checkpoint=checkpoint)
    if att.profile_hash != view.current.profile_hash:
        raise NHEError("capability attestation: profile_hash is not the chain's current profile")
    if not isinstance(att.capability, str) or not att.capability:
        raise NHEError("capability attestation: capability must be a non-empty string")
    leaf = _leaf_hash(capability_leaf_input(att.capability, att.salt))
    if not _verify_inclusion(att.leaf_index, att.tree_size, leaf, att.path, att.profile_hash):
        raise NHEError("capability attestation: inclusion proof does not verify")
    return view
