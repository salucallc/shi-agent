# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/audit.py - draft-ruvalcaba-nhe-audit-00, the NHE Reasoning-Audit Log.

A tamper-evident, content-optional audit chain for one subject (an NHE):

  * Section 4.1: the entry, exactly the thirteen fields the draft lists, and entry_hash = HASH(CANON(entry)).
  * Section 4.2: CANON, every field an 8-octet big-endian length then its payload; integers as fixed
    8-octet big-endian values; an absent optional field as the sentinel length 0xFFFFFFFFFFFFFFFF with no
    payload, which never equals a present empty value (length 0).
  * Section 4.3: genesis prev_hash = HASH(CANON(subject_id)); every later prev_hash equals the predecessor's
    entry hash; appends serialized by one writer (a lock plus an optional compare-and-set on the head);
    range verification with the genesis special case or a caller-provided anchor.
  * Section 5: content_mode full | hash-only | none; content kept apart from the chain, so it can be
    redacted without touching any bound field; stored content sealed with AES-256-GCM using the entry
    hash as associated data, under random 96-bit nonces with a per-key record cap that forces rotation.
  * Section 6: prove-without-exposing. Proof access and content access are separate grants; a proof
    carries metadata and links only, never content.
  * Section 10: chain heads signed under the subject's identity key (the hybrid suite of common.py),
    and a local reconciliation check so a failure to record shows up as a gap rather than vanishing.

The draft names HASH but does not fix it; this module uses SHA3-256 (see docs/nhe/audit.md).
Wire and proof encodings are deferred by the draft (Section 9); the dict forms here are local only.
Every choice made where the draft is silent is listed in docs/nhe/audit.md.
"""
from __future__ import annotations

import os
import re
import struct
import threading
import time
from dataclasses import dataclass
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .common import HybridKey, HybridPublic, NHEError, hexlower, sha3_256, unhex

DRAFT = "draft-ruvalcaba-nhe-audit-00"
HASH_NAME = "sha3-256"
HASH_LEN = 32
ABSENT = 0xFFFFFFFFFFFFFFFF          # Section 4.2 absent-field sentinel
U64_MAX = 0xFFFFFFFFFFFFFFFF

CAPTURE_MODES = ("reasoning", "action")
CONTENT_MODES = ("full", "hash-only", "none")

# NIST SP 800-38D section 8.3: with random 96-bit IVs, at most 2**32 invocations per key.
NIST_RANDOM_IV_LIMIT = 2 ** 32

# Section 4.1 field order, which is also the CANON order. Kinds: u64, str, digest.
FIELDS = (
    ("entry_index", "u64", False),
    ("request_id", "str", False),
    ("timestamp", "str", False),
    ("subject_id", "str", False),
    ("provider", "str", True),
    ("model", "str", True),
    ("content_hash", "digest", True),   # absent only when content_mode is "none" (docs/nhe/audit.md)
    ("token_count", "u64", True),
    ("byte_count", "u64", False),
    ("tokenizer_id", "str", True),
    ("capture_mode", "str", False),
    ("content_mode", "str", False),
    ("prev_hash", "digest", False),
)
FIELD_NAMES = tuple(n for n, _, _ in FIELDS)

_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d{9})Z$")
_SUBJECT = re.compile(r"^[0-9a-f]{64}$")

PROOF = "proof"
CONTENT = "content"
SCOPES = (PROOF, CONTENT)


def audit_hash(b: bytes) -> bytes:
    """HASH of Sections 4.1 and 4.3. SHA3-256; the draft leaves the suite to a future registry (Section 11)."""
    return sha3_256(b)


# --------------------------------------------------------------------------- timestamps (Section 4.1)

def now_rfc3339_ns() -> str:
    """RFC 3339 UTC with nanosecond precision: YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ."""
    ns = time.time_ns()
    sec, frac = divmod(ns, 1_000_000_000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec)) + f".{frac:09d}Z"


def check_timestamp(s) -> str:
    m = _TS.match(s) if isinstance(s, str) else None
    if not m:
        raise NHEError(f"timestamp {s!r} is not RFC 3339 UTC with nanosecond precision")
    try:
        datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        raise NHEError(f"timestamp {s!r} is not a valid date and time") from None
    return s


# --------------------------------------------------------------------------- CANON (Section 4.2)

def _len(n: int) -> bytes:
    return struct.pack(">Q", n)


def canon_field(value, kind: str, nullable: bool = True) -> bytes:
    """One field: 8-octet big-endian length, then payload. None is the ABSENT sentinel, no payload."""
    if value is None:
        if not nullable:
            raise NHEError("a required field is absent")
        return _len(ABSENT)
    if kind == "u64":
        if isinstance(value, bool) or not isinstance(value, int):
            raise NHEError(f"integer field holds {type(value).__name__}")
        if value < 0 or value > U64_MAX:
            raise NHEError("integer field outside 0..2**64-1")
        payload = struct.pack(">Q", value)
    elif kind == "str":
        if not isinstance(value, str):
            raise NHEError(f"string field holds {type(value).__name__}")
        try:
            payload = value.encode("utf-8")
        except UnicodeEncodeError:
            raise NHEError("string field is not encodable as UTF-8") from None
    elif kind == "digest":
        if not isinstance(value, (bytes, bytearray)) or len(value) != HASH_LEN:
            raise NHEError(f"digest field must be {HASH_LEN} octets")
        payload = bytes(value)
    else:
        raise NHEError(f"unknown CANON field kind {kind!r}")
    if len(payload) >= ABSENT:
        raise NHEError("field payload collides with the absent sentinel")
    return _len(len(payload)) + payload


def canon_subject(subject_id: str) -> bytes:
    """CANON(subject_id): the subject identity as a single-field CANON encoding (Section 4.3)."""
    return canon_field(check_subject(subject_id), "str", nullable=False)


def genesis_anchor(subject_id: str) -> bytes:
    """Section 4.3: the genesis entry's prev_hash, HASH(CANON(subject_id))."""
    return audit_hash(canon_subject(subject_id))


def check_subject(subject_id) -> str:
    """subject_id is the identity key hash of draft-ruvalcaba-nhe-identity-00 section 3, in lowercase hex."""
    if not isinstance(subject_id, str) or not _SUBJECT.match(subject_id):
        raise NHEError("subject_id must be the 64-character lowercase hex identity key hash")
    return subject_id


# --------------------------------------------------------------------------- the entry (Section 4.1)

@dataclass(frozen=True)
class AuditEntry:
    entry_index: int
    request_id: str
    timestamp: str
    subject_id: str
    provider: str | None
    model: str | None
    content_hash: bytes | None
    token_count: int | None
    byte_count: int
    tokenizer_id: str | None
    capture_mode: str
    content_mode: str
    prev_hash: bytes

    def validate(self) -> "AuditEntry":
        check_subject(self.subject_id)
        check_timestamp(self.timestamp)
        if self.capture_mode not in CAPTURE_MODES:
            raise NHEError(f"capture_mode {self.capture_mode!r} is not one of {CAPTURE_MODES}")
        if self.content_mode not in CONTENT_MODES:
            raise NHEError(f"content_mode {self.content_mode!r} is not one of {CONTENT_MODES}")
        if self.content_mode == "none":
            if self.content_hash is not None:
                raise NHEError("content_mode none: no content was captured, so content_hash must be absent")
        elif self.content_hash is None:
            raise NHEError(f"content_mode {self.content_mode}: content_hash is required")
        if self.token_count is not None and self.tokenizer_id is None and self.provider is None:
            raise NHEError("token_count needs a provider-reported count or a named tokenizer (Section 4.1)")
        if self.tokenizer_id == "":
            raise NHEError("tokenizer_id, when present, must name a tokenizer")
        canon(self)   # type and range checks for every field
        return self

    def entry_hash(self) -> bytes:
        return audit_hash(canon(self))

    def to_dict(self) -> dict:
        """Local dict form: digests in lowercase hex. Not a wire encoding (Section 9 defers that)."""
        d = {}
        for n in FIELD_NAMES:
            v = getattr(self, n)
            d[n] = hexlower(v) if isinstance(v, (bytes, bytearray)) else v
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "AuditEntry":
        if not isinstance(d, dict):
            raise NHEError("entry is not an object")
        missing = [n for n in FIELD_NAMES if n not in d]
        extra = [k for k in d if k not in FIELD_NAMES and k != "entry_hash"]
        if missing:
            raise NHEError(f"entry lacks bound fields {missing}")
        if extra:
            raise NHEError(f"entry carries unknown fields {extra}")
        kw = {}
        for n, kind, _ in FIELDS:
            v = d[n]
            kw[n] = unhex(v, HASH_LEN, n) if (kind == "digest" and v is not None) else v
        e = cls(**kw).validate()
        if "entry_hash" in d and unhex(d["entry_hash"], HASH_LEN, "entry_hash") != e.entry_hash():
            raise NHEError(f"entry {e.entry_index}: stored entry_hash does not match the recomputed one")
        return e


def canon(entry: AuditEntry) -> bytes:
    """CANON(entry): the Section 4.1 fields, in that order, each per canon_field."""
    return b"".join(canon_field(getattr(entry, n), kind, nullable) for n, kind, nullable in FIELDS)


def entry_hash(entry: AuditEntry) -> bytes:
    return entry.entry_hash()


# --------------------------------------------------------------------------- verification (Section 4.3)

def verify_range(entries, anchor: bytes | None = None) -> bytes:
    """Verify a contiguous range; return the last entry hash. Raises NHEError on any failure.

    A range starting at index 0 is checked against HASH(CANON(subject_id)); any other start needs the
    caller to supply anchor (the predecessor's entry hash), otherwise the link cannot be evaluated."""
    entries = [e if isinstance(e, AuditEntry) else AuditEntry.from_dict(e) for e in entries]
    if not entries:
        raise NHEError("empty range: nothing to verify")
    first = entries[0].validate()
    subject = first.subject_id
    if first.entry_index == 0:
        expected = genesis_anchor(subject)
        if anchor is not None and anchor != expected:
            raise NHEError("caller anchor disagrees with the genesis anchor")
    elif anchor is None:
        raise NHEError(f"range starts at {first.entry_index}: an anchor for the predecessor link is required")
    else:
        expected = anchor
    prev_index = first.entry_index - 1
    for e in entries:
        e.validate()
        if e.subject_id != subject:
            raise NHEError(f"entry {e.entry_index}: subject differs; a chain belongs to one subject")
        if e.entry_index != prev_index + 1:
            raise NHEError(f"entry {e.entry_index}: index does not follow {prev_index}")
        if e.prev_hash != expected:
            raise NHEError(f"entry {e.entry_index}: prev_hash does not match the predecessor")
        expected = e.entry_hash()
        prev_index = e.entry_index
    return expected


# --------------------------------------------------------------------------- AEAD content (Section 5)

@dataclass(frozen=True)
class SealedContent:
    key_id: int
    nonce: bytes
    ciphertext: bytes


class ContentVault:
    """AES-256-GCM for stored content, the entry hash as associated data (Section 5).

    Random 96-bit nonces; each key seals at most max_records_per_key records, then refuses until rotated.
    The cap may only be narrowed below the NIST SP 800-38D random-IV limit of 2**32."""

    def __init__(self, key: bytes | None = None, max_records_per_key: int = NIST_RANDOM_IV_LIMIT):
        if isinstance(max_records_per_key, bool) or not isinstance(max_records_per_key, int) \
                or not 0 < max_records_per_key <= NIST_RANDOM_IV_LIMIT:
            raise NHEError("max_records_per_key must be 1..2**32; it may narrow the NIST limit, never widen it")
        self.max_records_per_key = max_records_per_key
        self._keys: dict[int, bytes] = {}
        self._counts: dict[int, int] = {}
        self._current = -1
        self._lock = threading.Lock()
        self.rotate(key)

    def rotate(self, key: bytes | None = None) -> int:
        key = AESGCM.generate_key(bit_length=256) if key is None else key
        if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
            raise NHEError("content key must be 32 octets (AES-256)")
        with self._lock:
            self._current += 1
            self._keys[self._current] = bytes(key)
            self._counts[self._current] = 0
            return self._current

    @property
    def current_key_id(self) -> int:
        return self._current

    def records_sealed(self, key_id: int) -> int:
        return self._counts[key_id]

    def seal(self, entry_hash_: bytes, content: bytes) -> SealedContent:
        if not isinstance(entry_hash_, bytes) or len(entry_hash_) != HASH_LEN:
            raise NHEError("associated data must be a 32-octet entry hash")
        with self._lock:
            kid = self._current
            if self._counts[kid] >= self.max_records_per_key:
                raise NHEError(f"content key {kid} reached its record cap; rotate before sealing more")
            self._counts[kid] += 1
            key = self._keys[kid]
        nonce = os.urandom(12)
        return SealedContent(kid, nonce, AESGCM(key).encrypt(nonce, bytes(content), entry_hash_))

    def open(self, entry_hash_: bytes, sealed: SealedContent) -> bytes:
        key = self._keys.get(sealed.key_id)
        if key is None:
            raise NHEError(f"content key {sealed.key_id} is not held")
        try:
            return AESGCM(key).decrypt(sealed.nonce, sealed.ciphertext, entry_hash_)
        except InvalidTag:
            raise NHEError("content does not authenticate for this entry") from None


# --------------------------------------------------------------------------- proofs (Section 6) and heads (Section 10)

@dataclass(frozen=True)
class SignedHead:
    subject_id: str
    entry_index: int
    entry_hash: bytes
    signature: dict

    def message(self) -> bytes:
        return head_message(self.subject_id, self.entry_index, self.entry_hash)


def head_message(subject_id: str, entry_index: int, head_hash: bytes) -> bytes:
    """What a head signature covers: CANON of a domain tag, the subject, the head index and hash."""
    return (canon_field(DRAFT + "/head", "str", False) + canon_field(subject_id, "str", False)
            + canon_field(entry_index, "u64", False) + canon_field(head_hash, "digest", False))


def verify_head(head: SignedHead, public: HybridPublic) -> None:
    """The signer must be the subject: subject_id equals the key hash of public, and both halves verify."""
    check_subject(head.subject_id)
    if hexlower(public.key_hash()) != head.subject_id:
        raise NHEError("head is signed by a key that is not the subject's identity key")
    if not public.verify(head.signature, head.message()):
        raise NHEError("head signature does not verify")


@dataclass(frozen=True)
class InclusionProof:
    """Metadata-only proof that entry target_index is in the chain and linked to its neighbours.

    entries runs from the target's predecessor (or the genesis) through the head; no content is carried."""
    subject_id: str
    target_index: int
    entries: tuple

    def to_dict(self) -> dict:
        return {"subject_id": self.subject_id, "target_index": self.target_index,
                "entries": [e.to_dict() for e in self.entries]}


def verify_proof(proof: InclusionProof, trusted_head: bytes | None = None,
                 signed_head: SignedHead | None = None, public: HybridPublic | None = None) -> AuditEntry:
    """Check a proof against a head the verifier trusts; return the proven entry's metadata.

    The trust comes from trusted_head (a head hash obtained out of band) or from signed_head plus the
    subject's public key. Without either, linkage proves nothing about the real chain: refused."""
    if trusted_head is None and (signed_head is None or public is None):
        raise NHEError("no trusted head: give a head hash or a signed head and the subject's public key")
    entries = list(proof.entries)
    if not entries:
        raise NHEError("proof carries no entries")
    first = entries[0]
    if first.entry_index != max(0, proof.target_index - 1):
        raise NHEError("proof does not start at the target's predecessor (or the genesis)")
    # From index 0 the genesis anchor is checked. Otherwise the predecessor is carried as metadata: its
    # own backward link leaves the proof, so its prev_hash is taken as given, while its entry hash is
    # recomputed and must be the target's prev_hash, and every later link up to the head is checked.
    anchor = None if first.entry_index == 0 else first.prev_hash
    head_hash = verify_range(entries, anchor=anchor)
    head = entries[-1]
    if any(e.subject_id != proof.subject_id for e in entries):
        raise NHEError("proof subject differs from its entries")
    if trusted_head is not None and head_hash != trusted_head:
        raise NHEError("proof does not end at the trusted head")
    if signed_head is not None:
        verify_head(signed_head, public)
        if (signed_head.subject_id, signed_head.entry_index, signed_head.entry_hash) != \
                (proof.subject_id, head.entry_index, head_hash):
            raise NHEError("proof does not end at the signed head")
    for e in entries:
        if e.entry_index == proof.target_index:
            return e
    raise NHEError("proof does not contain its target")


# --------------------------------------------------------------------------- the chain (Sections 4.3, 5, 6)

@dataclass
class _Slot:
    entry: AuditEntry
    sealed: SealedContent | None = None
    redacted: bool = False


class AuditChain:
    """One subject's audit chain, with a single writer (Section 4.3).

    append() holds a lock across read-head, build, link and store, and accepts expected_head for a
    compare-and-set; a stale expected_head is refused rather than retried. Content for content_mode
    "full" is sealed in the vault; "hash-only" binds the digest and keeps nothing; "none" keeps nothing.
    Proof access and content access are granted separately per principal (Section 6)."""

    def __init__(self, subject_id: str, vault: ContentVault | None = None):
        self.subject_id = check_subject(subject_id)
        self.vault = vault
        self._slots: list[_Slot] = []
        self._grants: dict[str, frozenset] = {}
        self._lock = threading.Lock()

    # -- chain state
    def __len__(self) -> int:
        return len(self._slots)

    @property
    def entries(self) -> list[AuditEntry]:
        return [s.entry for s in self._slots]

    def head(self) -> bytes:
        """Hash of the last entry, or the genesis anchor when the chain is empty."""
        with self._lock:
            return self._head_locked()

    def _head_locked(self) -> bytes:
        return self._slots[-1].entry.entry_hash() if self._slots else genesis_anchor(self.subject_id)

    # -- append
    def append(self, *, request_id: str, capture_mode: str, content_mode: str,
               content: bytes | None = None, byte_count: int | None = None,
               provider: str | None = None, model: str | None = None,
               token_count: int | None = None, tokenizer_id: str | None = None,
               timestamp: str | None = None, expected_head: bytes | None = None) -> AuditEntry:
        if content_mode not in CONTENT_MODES:
            raise NHEError(f"content_mode {content_mode!r} is not one of {CONTENT_MODES}")
        if content_mode == "none":
            if content is not None:
                raise NHEError("content_mode none: content must not be passed")
            if byte_count is None:
                raise NHEError("byte_count is always present; give it when content is not captured")
            content_hash = None
        else:
            if not isinstance(content, (bytes, bytearray)):
                raise NHEError(f"content_mode {content_mode}: content octets are required")
            content = bytes(content)
            if byte_count is None:
                byte_count = len(content)
            elif byte_count != len(content):
                raise NHEError("byte_count does not match the content")
            content_hash = audit_hash(content)
        if content_mode == "full" and self.vault is None:
            raise NHEError("content_mode full needs a ContentVault: stored content is sealed (Section 5)")
        with self._lock:
            head = self._head_locked()
            if expected_head is not None and expected_head != head:
                raise NHEError("chain head moved: compare-and-set failed")
            entry = AuditEntry(
                entry_index=len(self._slots), request_id=request_id,
                timestamp=now_rfc3339_ns() if timestamp is None else timestamp,
                subject_id=self.subject_id, provider=provider, model=model, content_hash=content_hash,
                token_count=token_count, byte_count=byte_count, tokenizer_id=tokenizer_id,
                capture_mode=capture_mode, content_mode=content_mode, prev_hash=head).validate()
            sealed = self.vault.seal(entry.entry_hash(), content) if content_mode == "full" else None
            self._slots.append(_Slot(entry, sealed))
            return entry

    def verify(self) -> bytes:
        with self._lock:
            entries = [s.entry for s in self._slots]
        return verify_range(entries)

    # -- retention (Section 5): content goes, bound fields stay
    def redact(self, index: int) -> None:
        with self._lock:
            slot = self._slot(index)
            slot.sealed = None
            slot.redacted = True

    def content_state(self, index: int) -> str:
        """'stored', 'redacted', 'hash-only' or 'none'."""
        slot = self._slot(index)
        if slot.entry.content_mode != "full":
            return slot.entry.content_mode
        return "redacted" if slot.redacted else "stored"

    def _slot(self, index: int) -> _Slot:
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(self._slots):
            raise NHEError(f"no entry at index {index!r}")
        return self._slots[index]

    # -- scopes (Section 6)
    def grant(self, principal: str, *scopes: str) -> None:
        for s in scopes:
            if s not in SCOPES:
                raise NHEError(f"unknown scope {s!r}")
        with self._lock:
            self._grants[principal] = self._grants.get(principal, frozenset()) | frozenset(scopes)

    def revoke(self, principal: str, *scopes: str) -> None:
        with self._lock:
            self._grants[principal] = self._grants.get(principal, frozenset()) - frozenset(scopes)

    def _require(self, principal: str, scope: str) -> None:
        if scope not in self._grants.get(principal, frozenset()):
            raise NHEError(f"{principal!r} lacks the {scope}-access scope")

    def prove(self, principal: str, index: int) -> InclusionProof:
        """Proof-access scope: metadata of the target's predecessor (if any) through the head."""
        self._require(principal, PROOF)
        with self._lock:
            self._slot(index)
            start = max(0, index - 1)
            entries = tuple(s.entry for s in self._slots[start:])
        return InclusionProof(self.subject_id, index, entries)

    def read_content(self, principal: str, index: int) -> bytes:
        """Content-access scope: the stored content, authenticated against the entry and its content_hash."""
        self._require(principal, CONTENT)
        with self._lock:
            slot = self._slot(index)
            entry, sealed = slot.entry, slot.sealed
        if entry.content_mode != "full":
            raise NHEError(f"entry {index} has content_mode {entry.content_mode}; no content was stored")
        if sealed is None:
            raise NHEError(f"entry {index}: content was redacted")
        content = self.vault.open(entry.entry_hash(), sealed)
        if audit_hash(content) != entry.content_hash:
            raise NHEError(f"entry {index}: content does not match the bound content_hash")
        return content

    # -- authorship (Section 10)
    def sign_head(self, key: HybridKey) -> SignedHead:
        if hexlower(key.public.key_hash()) != self.subject_id:
            raise NHEError("only the subject's identity key signs its chain head")
        with self._lock:
            if not self._slots:
                raise NHEError("empty chain: no head to sign")
            idx, h = len(self._slots) - 1, self._head_locked()
        return SignedHead(self.subject_id, idx, h, key.sign(head_message(self.subject_id, idx, h)))


def subject_id_for(public: HybridPublic) -> str:
    """The subject_id of an identity: its identity key hash in lowercase hex."""
    return hexlower(public.key_hash())


# --------------------------------------------------------------------------- reconciliation (Sections 7, 10)

@dataclass(frozen=True)
class Reconciliation:
    missing_remote: tuple          # indices the local chain holds that the remote copy lacks
    diverged_at: int | None        # first index whose entry hash differs, or None

    @property
    def clean(self) -> bool:
        return not self.missing_remote and self.diverged_at is None


def reconcile(local, remote) -> Reconciliation:
    """Compare the local identity-anchored copy with the remote chain. Both must verify on their own;
    a gap or a divergence is reported, never smoothed over (a failure to record is a security event)."""
    local = [e if isinstance(e, AuditEntry) else AuditEntry.from_dict(e) for e in local]
    remote = [e if isinstance(e, AuditEntry) else AuditEntry.from_dict(e) for e in remote]
    if not local:
        raise NHEError("local chain is empty: nothing to reconcile against")
    verify_range(local)
    if remote:
        verify_range(remote)
        if remote[0].subject_id != local[0].subject_id:
            raise NHEError("local and remote chains belong to different subjects")
    diverged = None
    for a, b in zip(local, remote):
        if a.entry_hash() != b.entry_hash():
            diverged = a.entry_index
            break
    missing = tuple(e.entry_index for e in local[len(remote):])
    return Reconciliation(missing, diverged)


__all__ = [
    "DRAFT", "HASH_NAME", "ABSENT", "CAPTURE_MODES", "CONTENT_MODES", "FIELDS", "FIELD_NAMES",
    "NIST_RANDOM_IV_LIMIT", "PROOF", "CONTENT", "SCOPES",
    "audit_hash", "now_rfc3339_ns", "check_timestamp", "check_subject", "canon_field", "canon",
    "canon_subject", "genesis_anchor", "entry_hash", "AuditEntry", "verify_range",
    "SealedContent", "ContentVault", "SignedHead", "head_message", "verify_head",
    "InclusionProof", "verify_proof", "AuditChain", "subject_id_for", "Reconciliation", "reconcile",
]
