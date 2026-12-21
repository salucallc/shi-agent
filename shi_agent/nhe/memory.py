# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/memory.py - draft-ruvalcaba-nhe-memory-00 (NHE Memory), as a pure library.

Part I (section 4), verifiable memory records:
  * canon / content_hash: CANON per content type (section 4.2) and HASH = SHA3-256.
  * MemoryRecord: the section 4.1 structure. record_id is content-addressed: a digest over the
    forward fields (content_type, content_hash, relational_pairs), so it is write-once and
    version-specific by construction, and back_references are outside it.
  * RecordStore: atomic forward commit (section 4.5), resolution ONLY by frozen record_id
    (section 4.3), idempotent back-reference patching keyed on (referencing, referenced).
  * validate_content / validate_identity / validate_relational / localize / corroborate:
    section 4.4 per-record validation and tamper localization.
  * attest / verify_attestation: the identity signature section 7 requires where authorship must
    be proven.

Part II (section 5), reputation-weighted reconciliation:
  * compute_delta / Delta: new, modified, and absent (a confidence reduction, never a deletion).
  * SharedMemory: identity-bound contributors with lineage edges, signed proposals, the
    reputation-bounded merge (section 5.2), corroboration with the independence guard (section
    5.4), lineage quarantine with lineage-scoped rollback, and provenance tracing (section 5.3).
  * MergePolicy / EmaReputation: the pluggable policies. The defaults here are one choice each,
    not the protocol; section 5.2 says the reputation formula is not fixed by the draft.

Confidence and reputation are fixed-point integers in parts per million (SCALE), because the
shared canonical JSON refuses floats. Every choice the draft leaves open is in docs/nhe/memory.md.
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field, replace
from typing import Callable, Iterable, Mapping

from .common import HybridKey, HybridPublic, NHEError, hexlower, jcs, sha3_256, unhex

DRAFT = "draft-ruvalcaba-nhe-memory-00"
CONTENT_TYPES = ("text", "structured", "binary")
SCALE = 1_000_000           # confidence and reputation: integers in (0, SCALE], i.e. (0, 1]

TAG_RECORD_ID = b"nhe-memory-00/record-id\x00"
TAG_ATTEST = b"nhe-memory-00/record-attestation\x00"
TAG_DELTA = b"nhe-memory-00/delta\x00"
TAG_DERIVE = b"nhe-memory-00/derive\x00"
TAG_SLICE = b"nhe-memory-00/slice\x00"


def _hex32(s, what: str) -> str:
    unhex(s, 32, what)
    return s


# =========================================================================== Part I, section 4.2

def canon(content_type: str, content) -> bytes:
    """CANON (section 4.2). text: NFC-normalized UTF-8. structured: canonical JSON (RFC 8785 as
    restricted in common.jcs). binary: the octets verbatim. Anything else is a refusal."""
    if content_type == "text":
        if not isinstance(content, str):
            raise NHEError("text content must be a str")
        try:
            return unicodedata.normalize("NFC", content).encode("utf-8")
        except UnicodeEncodeError:
            raise NHEError("text content is not encodable as UTF-8 (lone surrogate)") from None
    if content_type == "structured":
        if not isinstance(content, (dict, list)):
            raise NHEError("structured content must be a JSON object or array")
        return jcs(content)
    if content_type == "binary":
        if not isinstance(content, (bytes, bytearray)):
            raise NHEError("binary content must be bytes")
        return bytes(content)
    raise NHEError(f"content type {content_type!r} is not one of {CONTENT_TYPES}")


def content_hash(content_type: str, content) -> str:
    """HASH(CANON(content)) as lowercase hex; HASH is SHA3-256."""
    return hexlower(sha3_256(canon(content_type, content)))


def _content_to_json(content_type: str, content):
    canon(content_type, content)  # type check
    return hexlower(bytes(content)) if content_type == "binary" else content


def _content_from_json(content_type: str, value):
    if content_type == "binary":
        return unhex(value, None, "binary content")
    canon(content_type, value)
    return value


# =========================================================================== Part I, section 4.1

@dataclass(frozen=True)
class RelationalPair:
    """{R.record_id, R.content_hash as of the referencing record's write time} (section 4.1)."""
    record_id: str
    content_hash: str

    def __post_init__(self):
        _hex32(self.record_id, "relational pair record_id")
        _hex32(self.content_hash, "relational pair content_hash")


@dataclass(frozen=True)
class BackReference:
    """{later.record_id, later.content_hash}: append-only, outside every integrity check."""
    record_id: str
    content_hash: str

    def __post_init__(self):
        _hex32(self.record_id, "back-reference record_id")
        _hex32(self.content_hash, "back-reference content_hash")


def compute_record_id(content_type: str, content_hash_hex: str, pairs: Iterable[RelationalPair]) -> str:
    """The content address of a record's forward fields. back_references are not an input."""
    body = {"content_type": content_type, "content_hash": content_hash_hex,
            "relational_pairs": [[p.record_id, p.content_hash] for p in pairs]}
    return hexlower(sha3_256(TAG_RECORD_ID + jcs(body)))


@dataclass(frozen=True)
class MemoryRecord:
    record_id: str
    content_type: str
    content: object
    content_hash: str
    relational_pairs: tuple = ()
    back_references: tuple = ()

    def to_json(self) -> dict:
        return {"record_id": self.record_id, "content_type": self.content_type,
                "content": _content_to_json(self.content_type, self.content),
                "content_hash": self.content_hash,
                "relational_pairs": [{"record_id": p.record_id, "content_hash": p.content_hash}
                                     for p in self.relational_pairs],
                "back_references": [{"record_id": b.record_id, "content_hash": b.content_hash}
                                    for b in self.back_references]}

    @classmethod
    def from_json(cls, obj) -> "MemoryRecord":
        """Parse without judging integrity: a tampered record must still load so it can be
        localized. Shape errors (missing or unknown fields, bad hex) are refusals."""
        keys = {"record_id", "content_type", "content", "content_hash", "relational_pairs", "back_references"}
        if not isinstance(obj, dict) or set(obj) != keys:
            raise NHEError(f"a memory record has exactly the fields {sorted(keys)}")
        ct = obj["content_type"]
        if ct not in CONTENT_TYPES:
            raise NHEError(f"content type {ct!r} is not one of {CONTENT_TYPES}")

        def pairs(name, kind):
            v = obj[name]
            if not isinstance(v, list):
                raise NHEError(f"{name} must be a list")
            out = []
            for p in v:
                if not isinstance(p, dict) or set(p) != {"record_id", "content_hash"}:
                    raise NHEError(f"{name} entries have exactly record_id and content_hash")
                out.append(kind(p["record_id"], p["content_hash"]))
            return tuple(out)
        return cls(_hex32(obj["record_id"], "record_id"), ct, _content_from_json(ct, obj["content"]),
                   _hex32(obj["content_hash"], "content_hash"),
                   pairs("relational_pairs", RelationalPair), pairs("back_references", BackReference))


def build_record(content_type: str, content, referenced: Iterable[MemoryRecord] = ()) -> MemoryRecord:
    """Make a record from the referenced records THEMSELVES (never from a query): each pair freezes
    the referenced record's record_id and content_hash as they are now. Duplicates are refused."""
    pairs = tuple(RelationalPair(r.record_id, r.content_hash) for r in referenced)
    if len({p.record_id for p in pairs}) != len(pairs):
        raise NHEError("a record references the same prior record twice")
    h = content_hash(content_type, content)
    return MemoryRecord(compute_record_id(content_type, h, pairs), content_type, content, h, pairs, ())


# =========================================================================== Part I, section 4.4

def validate_content(record: MemoryRecord) -> bool:
    """Content validation: recompute HASH(CANON(content)) and compare. The record alone."""
    try:
        return content_hash(record.content_type, record.content) == record.content_hash
    except NHEError:
        return False


def validate_identity(record: MemoryRecord) -> bool:
    """Forward-field binding (an addition, see memory.md): record_id must equal the digest of
    content_type, content_hash and relational_pairs. Catches an altered pointer or a content and
    hash rewritten together, which content validation alone cannot see."""
    return compute_record_id(record.content_type, record.content_hash, record.relational_pairs) == record.record_id


@dataclass(frozen=True)
class PairFinding:
    referenced_id: str
    kind: str           # "ok" | "missing" | "mismatch"
    stored_hash: str
    recomputed_hash: str | None


def validate_relational(record: MemoryRecord, resolve: Callable[[str], MemoryRecord | None]) -> list[PairFinding]:
    """Relational validation: for each pair, fetch the referenced record BY ITS record_id, recompute
    its content hash and compare to the pair. Only the record and its direct references are read."""
    out = []
    for p in record.relational_pairs:
        r = resolve(p.record_id)
        if r is None:
            out.append(PairFinding(p.record_id, "missing", p.content_hash, None))
            continue
        try:
            h = content_hash(r.content_type, r.content)
        except NHEError:
            h = None
        out.append(PairFinding(p.record_id, "ok" if h == p.content_hash else "mismatch", p.content_hash, h))
    return out


@dataclass(frozen=True)
class Localization:
    record_id: str
    verdict: str        # "intact" | "tampered" | "identity_mismatch" | "observing_upstream" | "missing"
    upstream: tuple = ()  # PairFinding entries that did not pass


def localize(store: "RecordStore", record_id: str) -> Localization:
    """Section 4.4: a record failing its own content check is the tampered node; one that passes
    but fails relational validation is intact and merely observing an upstream fault, which is
    localized to the referenced record_id."""
    r = store.get(record_id)
    if r is None:
        return Localization(record_id, "missing")
    if not validate_content(r):
        return Localization(record_id, "tampered")
    if not validate_identity(r):
        return Localization(record_id, "identity_mismatch")
    bad = tuple(f for f in validate_relational(r, store.get) if f.kind != "ok")
    return Localization(record_id, "observing_upstream" if bad else "intact", bad)


@dataclass(frozen=True)
class Corroboration:
    referenced_id: str
    recomputed_hash: str | None
    witnesses: tuple            # ((referencing_id, hash that witness's own pair attests), ...)
    verdict: str                # "consistent" | "referenced_altered" | "witnesses_disagree" | "no_witnesses"


def corroborate(store: "RecordStore", referenced_id: str) -> Corroboration:
    """Use the referenced record's back_references as an INDEX of later records that cite it. Each
    witness's claim is read from the witness's own write-once pair, and only witnesses that pass
    their own content and identity checks count. A back-reference never decides anything by itself
    (section 7: it is not admitted into forward validation)."""
    r = store.get(referenced_id)
    rec_hash = None
    if r is not None:
        try:
            rec_hash = content_hash(r.content_type, r.content)
        except NHEError:
            rec_hash = None
    witnesses = []
    for b in (r.back_references if r is not None else ()):
        w = store.get(b.record_id)
        if w is None or not validate_content(w) or not validate_identity(w):
            continue
        for p in w.relational_pairs:
            if p.record_id == referenced_id:
                witnesses.append((w.record_id, p.content_hash))
    attested = {h for _, h in witnesses}
    if not witnesses:
        verdict = "no_witnesses"
    elif len(attested) > 1:
        verdict = "witnesses_disagree"
    elif attested == {rec_hash}:
        verdict = "consistent"
    else:
        verdict = "referenced_altered"
    return Corroboration(referenced_id, rec_hash, tuple(witnesses), verdict)


# =========================================================================== Part I, sections 4.3 and 4.5

class RecordStore:
    """An in-memory record store. The only lookup is get(record_id): there is no "latest on
    subject X" query here at all, so validation cannot re-run a selection (section 4.3)."""

    def __init__(self):
        self._records: dict[str, MemoryRecord] = {}
        self._back: dict[str, dict[str, BackReference]] = {}

    def get(self, record_id: str) -> MemoryRecord | None:
        r = self._records.get(record_id)
        if r is None:
            return None
        return replace(r, back_references=tuple(self._back.get(record_id, {}).values()))

    def __contains__(self, record_id) -> bool:
        return record_id in self._records

    def __iter__(self):
        return iter(list(self._records))

    def write(self, content_type: str, content, references: Iterable[str] = (),
              patch_back_references: bool = True) -> MemoryRecord:
        """Build and commit a record that references prior records by record_id. A reference that
        does not resolve, or resolves to a record failing its own checks, is a refusal: hashing a
        damaged record into a new pair would launder the damage."""
        refs = []
        for rid in references:
            _hex32(rid, "referenced record_id")
            r = self.get(rid)
            if r is None:
                raise NHEError(f"referenced record {rid} is not in this store")
            if not (validate_content(r) and validate_identity(r)):
                raise NHEError(f"referenced record {rid} fails validation; refusing to reference it")
            refs.append(r)
        rec = build_record(content_type, content, refs)
        self.commit(rec)
        if patch_back_references:
            self.patch_back_references(rec.record_id)
        return self.get(rec.record_id)

    def commit(self, rec: MemoryRecord) -> None:
        """The single atomic forward write (section 4.5): one complete, validated, frozen object
        enters the map in one assignment, so no committed state holds a payload without its hash
        and pairs. Committing an identical record again is a no-op (content addressing)."""
        if rec.back_references:
            raise NHEError("a record is committed without back_references; they are patched in later")
        if not (validate_content(rec) and validate_identity(rec)):
            raise NHEError("refusing to commit a record whose hash or record_id does not match")
        existing = self._records.get(rec.record_id)
        if existing is not None:
            if existing != rec:
                raise NHEError(f"record {rec.record_id} already exists with different forward fields")
            return
        self._records[rec.record_id] = rec
        self._back.setdefault(rec.record_id, {})

    def patch_back_reference(self, referencing_id: str, referenced_id: str) -> bool:
        """Idempotent, retry-safe follow-on keyed on (referencing.record_id, referenced.record_id).
        Returns True if it appended, False if it was already present. Never touches forward fields."""
        referencing = self._records.get(referencing_id)
        if referencing is None or referenced_id not in self._records:
            raise NHEError("both records must be committed before a back-reference is patched")
        if referenced_id not in {p.record_id for p in referencing.relational_pairs}:
            raise NHEError(f"{referencing_id} does not reference {referenced_id}")
        slot = self._back.setdefault(referenced_id, {})
        if referencing_id in slot:
            return False
        slot[referencing_id] = BackReference(referencing_id, referencing.content_hash)
        return True

    def patch_back_references(self, referencing_id: str) -> int:
        rec = self._records.get(referencing_id)
        if rec is None:
            raise NHEError(f"record {referencing_id} is not committed")
        return sum(self.patch_back_reference(referencing_id, p.record_id)
                   for p in rec.relational_pairs if p.record_id in self._records)

    def repair_back_references(self) -> int:
        """Re-run every follow-on patch; safe after a crash at any point, safe to repeat."""
        return sum(self.patch_back_references(rid) for rid in list(self._records))

    def import_raw(self, obj) -> MemoryRecord:
        """Load a record from an untrusted source WITHOUT judging it, so that a damaged store can
        still be loaded and localized. Its back_references are kept as given (they are outside
        integrity and can only ever serve as an index)."""
        rec = MemoryRecord.from_json(obj)
        self._records[rec.record_id] = replace(rec, back_references=())
        self._back[rec.record_id] = {b.record_id: b for b in rec.back_references}
        return rec

    def export(self) -> list[dict]:
        return [self.get(rid).to_json() for rid in self._records]


def attest(record_id: str, key: HybridKey) -> dict:
    """Bind a record to its author's NHE identity (section 7): a hybrid signature over the record_id,
    which already covers content_hash and relational_pairs."""
    _hex32(record_id, "record_id")
    return {"identity_key_hash": hexlower(key.public.key_hash()),
            "signature": key.sign(TAG_ATTEST + unhex(record_id, 32))}


def verify_attestation(record: MemoryRecord, att: dict, public: HybridPublic) -> bool:
    """True only if the record is self-consistent, the attestation names this key, and both
    signature halves verify."""
    try:
        if not (validate_content(record) and validate_identity(record)):
            return False
        if att.get("identity_key_hash") != hexlower(public.key_hash()):
            return False
        return public.verify(att["signature"], TAG_ATTEST + unhex(record.record_id, 32))
    except (KeyError, TypeError, AttributeError, NHEError):
        return False


# =========================================================================== Part II, section 5.1

@dataclass(frozen=True)
class Entry:
    """One item as a slice or a derived state holds it. confidence is the holder's own value."""
    content_type: str
    content: object
    confidence: int

    def __post_init__(self):
        _ppm(self.confidence, "confidence")

    @property
    def content_hash(self) -> str:
        return content_hash(self.content_type, self.content)


def _ppm(v, what: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 < v <= SCALE:
        raise NHEError(f"{what} must be an integer in (0, {SCALE}] (parts per million)")
    return v


def slice_digest(entries: Mapping[str, Entry]) -> str:
    body = sorted([item_id, e.content_hash] for item_id, e in entries.items())
    return hexlower(sha3_256(TAG_SLICE + jcs(body)))


@dataclass(frozen=True)
class Delta:
    """Section 5.1. new: items not in the derived-from slice. modified: items whose content changed,
    naming the content_hash they changed from. absent: items present in the slice and missing from
    the derived state, as a confidence-reduction signal naming the version that went missing."""
    base: str
    new: tuple = ()         # ((item_id, Entry), ...)
    modified: tuple = ()    # ((item_id, prior_content_hash, Entry), ...)
    absent: tuple = ()      # ((item_id, prior_content_hash), ...)

    def __post_init__(self):
        _hex32(self.base, "delta base")
        ids = [i for i, _ in self.new] + [i for i, _, _ in self.modified] + [i for i, _ in self.absent]
        for i in ids:
            if not isinstance(i, str) or not i:
                raise NHEError("item_id must be a non-empty string")
        if len(set(ids)) != len(ids):
            raise NHEError("an item_id appears more than once in a delta")
        for _, prior, e in self.modified:
            _hex32(prior, "modified prior_content_hash")
            if e.content_hash == prior:
                raise NHEError("a modification must change the content")
        for _, prior in self.absent:
            _hex32(prior, "absent prior_content_hash")
        if not ids:
            raise NHEError("an empty delta is not a proposal")

    def to_json(self) -> dict:
        def ent(e: Entry):
            return {"content_type": e.content_type, "content": _content_to_json(e.content_type, e.content),
                    "content_hash": e.content_hash, "base_confidence": e.confidence}
        return {"draft": DRAFT, "base": self.base,
                "new": [{"item_id": i, **ent(e)} for i, e in self.new],
                "modified": [{"item_id": i, "prior_content_hash": p, **ent(e)} for i, p, e in self.modified],
                "absent": [{"item_id": i, "prior_content_hash": p} for i, p in self.absent]}

    @classmethod
    def from_json(cls, obj) -> "Delta":
        if not isinstance(obj, dict) or set(obj) != {"draft", "base", "new", "modified", "absent"}:
            raise NHEError("a delta has exactly draft, base, new, modified, absent")
        if obj["draft"] != DRAFT:
            raise NHEError(f"delta is for {obj['draft']!r}, not {DRAFT}")

        def ent(d, extra):
            if not isinstance(d, dict) or set(d) != {"item_id", "content_type", "content", "content_hash",
                                                     "base_confidence"} | extra:
                raise NHEError("malformed delta entry")
            e = Entry(d["content_type"], _content_from_json(d["content_type"], d["content"]), d["base_confidence"])
            if e.content_hash != d["content_hash"]:
                raise NHEError(f"delta entry {d['item_id']!r}: content_hash does not match its content")
            return e
        for k in ("new", "modified", "absent"):
            if not isinstance(obj[k], list):
                raise NHEError(f"delta {k} must be a list")
        absent = []
        for d in obj["absent"]:
            if not isinstance(d, dict) or set(d) != {"item_id", "prior_content_hash"}:
                raise NHEError("malformed absent entry")
            absent.append((d["item_id"], d["prior_content_hash"]))
        return cls(obj["base"],
                   tuple((d["item_id"], ent(d, set())) for d in obj["new"]),
                   tuple((d["item_id"], d["prior_content_hash"], ent(d, {"prior_content_hash"})) for d in obj["modified"]),
                   tuple(absent))

    def canonical(self) -> bytes:
        return jcs(self.to_json())


def compute_delta(base: Mapping[str, Entry], derived: Mapping[str, Entry]) -> Delta:
    """The difference between a derived state and the slice it was derived from. A change of
    confidence alone, with the same content, is not a delta entry (see memory.md)."""
    new, modified, absent = [], [], []
    for item_id in sorted(derived):
        e = derived[item_id]
        if item_id not in base:
            new.append((item_id, e))
        elif e.content_hash != base[item_id].content_hash:
            modified.append((item_id, base[item_id].content_hash, e))
    for item_id in sorted(base):
        if item_id not in derived:
            absent.append((item_id, base[item_id].content_hash))
    return Delta(slice_digest(base), tuple(new), tuple(modified), tuple(absent))


# =========================================================================== Part II policies (section 5.2)

class EmaReputation:
    """DEFAULT reputation policy, one choice among many (section 5.2 makes this pluggable): an
    exponential moving average toward 1 on acceptance and human confirmation and toward 0 on
    contradiction, clamped to [1, SCALE] so it stays inside (0, 1]. Unknown outcomes are refused."""

    def __init__(self, initial: int = SCALE // 2, alphas: Mapping[str, tuple[int, int]] | None = None):
        self._initial = _ppm(initial, "initial reputation")
        # outcome -> (target, alpha), both in ppm
        self.alphas = dict(alphas or {"accepted": (SCALE, 50_000),
                                      "human_confirmed": (SCALE, 200_000),
                                      "contradicted": (0, 200_000)})

    def initial(self) -> int:
        return self._initial

    def update(self, current: int, outcome: str) -> int:
        if outcome not in self.alphas:
            raise NHEError(f"reputation outcome {outcome!r} is not known to this policy")
        target, alpha = self.alphas[outcome]
        nxt = current + (alpha * (target - current)) // SCALE
        return min(SCALE, max(1, nxt))


@dataclass
class MergePolicy:
    """Every knob of the merge that the draft leaves to policy. The defaults are choices, not the
    protocol; interoperation needs only the delta format, the bounded-merge rule and provenance."""
    reputation: object = field(default_factory=EmaReputation)
    depth_factor: Callable[[int], int] = lambda depth: SCALE          # optional lineage-depth discount
    absence_weight: int = SCALE // 2                                    # a rep-1 absence halves confidence
    equivalent: Callable[[str, object, str, object], bool] = (
        lambda ct_a, a, ct_b, b: content_hash(ct_a, a) == content_hash(ct_b, b))
    lineage_distance: int = 3                                           # section 5.4 "configured distance"
    common_ancestor_is_dependent: bool = True                          # stricter than 5.4, see memory.md
    quarantine_value: int = 0
    authoritative_floor: int = 10_000                                   # below 0.01 is near-zero (section 7)


def bounded_confidence(base_confidence: int, reputation: int, depth_factor: int = SCALE) -> int:
    """Section 5.2: effective = base_confidence x contributor_reputation (x the optional depth
    factor). Rounded toward zero, so it never exceeds either bound."""
    _ppm(base_confidence, "base_confidence")
    _ppm(reputation, "reputation")
    if isinstance(depth_factor, bool) or not isinstance(depth_factor, int) or not 0 <= depth_factor <= SCALE:
        raise NHEError("depth factor must be an integer in [0, SCALE]")
    return (base_confidence * reputation // SCALE) * depth_factor // SCALE


def _noisy_or(c: int, e: int) -> int:
    """Corroboration of independent contributions: 1 - (1-c)(1-e), rounded toward zero."""
    prod = (SCALE - c) * (SCALE - e)
    return SCALE - (-(-prod // SCALE))


# =========================================================================== Part II, sections 5.2 to 5.4

@dataclass(frozen=True)
class Contributor:
    contributor_id: str         # hex identity_key_hash (identity-00 section 3)
    public: HybridPublic
    parent: str | None          # the lineage edge to the origin (section 5.3)
    derivation_signature: dict | None


@dataclass(frozen=True)
class Event:
    kind: str                   # "contribute" | "absent"
    contributor: str
    proposal: str               # digest of the signed proposal that carried it
    base_confidence: int | None
    reputation: int             # the contributor's reputation at merge time
    effective: int | None
    proposed_hash: str          # content_hash as proposed; differs from the version's only when clustered


@dataclass
class Version:
    content_type: str
    content: object
    content_hash: str
    events: list = field(default_factory=list)


@dataclass
class Item:
    item_id: str
    versions: dict = field(default_factory=dict)   # content_hash -> Version, insertion ordered


@dataclass(frozen=True)
class MergeAction:
    item_id: str
    content_hash: str
    action: str     # "created" | "versioned" | "corroborated" | "corroboration_denied" | "clustered" | "reduced"


def sign_delta(delta: Delta, key: HybridKey) -> dict:
    """A proposal: the delta, its contributor's identity, and a hybrid signature over both."""
    cid = hexlower(key.public.key_hash())
    return {"contributor": cid, "delta": delta.to_json(),
            "signature": key.sign(TAG_DELTA + jcs({"contributor": cid, "delta": delta.to_json()}))}


def derivation_certificate(parent: HybridKey, child: HybridPublic) -> dict:
    """The parent's signature over the child's identity: a lineage edge the parent is bound to."""
    return parent.sign(TAG_DERIVE + child.key_hash())


class SharedMemory:
    """A shared store that accepts signed deltas from identity-bound contributors."""

    def __init__(self, policy: MergePolicy | None = None):
        self.policy = policy or MergePolicy()
        self.items: dict[str, Item] = {}
        self.contributors: dict[str, Contributor] = {}
        self.reputation: dict[str, int] = {}
        self.proposals: dict[str, dict] = {}
        self.checkouts: dict[str, dict[str, str]] = {}
        self.quarantined_roots: set[str] = set()
        if self.policy.lineage_distance < 1:
            raise NHEError("lineage distance must be at least 1")

    # ---------------------------------------------------------------- contributors and lineage

    def register_root(self, public: HybridPublic) -> str:
        """An operator registers a contributor with no origin."""
        cid = hexlower(public.key_hash())
        self._add(Contributor(cid, public, None, None))
        return cid

    def register_derived(self, child: HybridPublic, parent_id: str, certificate: dict) -> str:
        """Record a derived contributor and its lineage edge, proven by the parent's signature."""
        parent = self.contributors.get(parent_id)
        if parent is None:
            raise NHEError(f"parent contributor {parent_id} is not registered")
        if self.is_quarantined(parent_id):
            raise NHEError("a quarantined contributor cannot derive contributors")
        if not parent.public.verify(certificate, TAG_DERIVE + child.key_hash()):
            raise NHEError("derivation certificate does not verify under the parent's identity")
        cid = hexlower(child.key_hash())
        self._add(Contributor(cid, child, parent_id, certificate))
        return cid

    def _add(self, c: Contributor) -> None:
        if c.contributor_id in self.contributors:
            raise NHEError(f"contributor {c.contributor_id} is already registered")
        self.contributors[c.contributor_id] = c
        self.reputation[c.contributor_id] = self.policy.reputation.initial()

    def ancestors(self, cid: str, limit: int | None = None) -> list[str]:
        """Most recent first: parent, grandparent, ... up to limit steps (all if None)."""
        out, cur = [], self.contributors[cid].parent
        while cur is not None and (limit is None or len(out) < limit):
            out.append(cur)
            cur = self.contributors[cur].parent
        return out

    def lineage_depth(self, cid: str) -> int:
        return len(self.ancestors(cid))

    def descendants(self, cid: str) -> set[str]:
        return {c for c in self.contributors if cid in self.ancestors(c)}

    def independent(self, a: str, b: str) -> bool:
        """Section 5.4: non-independent if either appears among the most recent ancestors of the
        other within the configured lineage distance. With common_ancestor_is_dependent (the
        default) two contributors sharing an ancestor within that distance are also dependent."""
        k = self.policy.lineage_distance
        if a == b:
            return False
        anc_a, anc_b = self.ancestors(a, k), self.ancestors(b, k)
        if a in anc_b or b in anc_a:
            return False
        if self.policy.common_ancestor_is_dependent and set(anc_a) & set(anc_b):
            return False
        return True

    def record_outcome(self, cid: str, outcome: str) -> int:
        if cid not in self.contributors:
            raise NHEError(f"contributor {cid} is not registered")
        r = self.policy.reputation.update(self.reputation[cid], outcome)
        self.reputation[cid] = _ppm(r, "reputation from policy")
        return r

    # ---------------------------------------------------------------- slices

    def checkout(self, item_ids: Iterable[str] | None = None) -> dict[str, Entry]:
        """The slice a contributor derives from: each item's current version. The slice digest is
        remembered so that a delta against it can be checked at merge."""
        ids = sorted(self.items) if item_ids is None else sorted(item_ids)
        out = {}
        for i in ids:
            v = self.current(i)
            if v is None:
                raise NHEError(f"item {i!r} has no current version to check out")
            out[i] = Entry(v.content_type, v.content, max(1, self.confidence(i, v.content_hash)))
        self.checkouts[slice_digest(out)] = {i: e.content_hash for i, e in out.items()}
        return out

    # ---------------------------------------------------------------- merge (section 5.2)

    def merge(self, proposal: dict) -> list[MergeAction]:
        """Verify, then apply, a signed delta. Every check runs before any state changes."""
        if not isinstance(proposal, dict) or set(proposal) != {"contributor", "delta", "signature"}:
            raise NHEError("a proposal has exactly contributor, delta, signature")
        cid = proposal["contributor"]
        c = self.contributors.get(cid)
        if c is None:
            raise NHEError(f"contributor {cid} is not registered")
        if self.is_quarantined(cid):
            raise NHEError(f"contributor {cid} is in a quarantined lineage")
        delta = Delta.from_json(proposal["delta"])
        body = TAG_DELTA + jcs({"contributor": cid, "delta": proposal["delta"]})
        if not c.public.verify(proposal["signature"], body):
            raise NHEError("proposal signature does not verify under the contributor's identity")
        base = self.checkouts.get(delta.base)
        if base is None:
            raise NHEError("delta base is not a slice this store issued; cannot tell what it changed")
        for item_id, prior, _ in delta.modified:
            if base.get(item_id) != prior:
                raise NHEError(f"modified {item_id!r} does not match the slice it claims to derive from")
        for item_id, prior in delta.absent:
            if base.get(item_id) != prior:
                raise NHEError(f"absent {item_id!r} does not match the slice it claims to derive from")
        for item_id, _ in delta.new:
            if item_id in base:
                raise NHEError(f"new {item_id!r} was in the slice; it is a modification")

        pid = hexlower(sha3_256(body))
        rep = self.reputation[cid]
        depth = self.policy.depth_factor(self.lineage_depth(cid))
        self.proposals[pid] = proposal
        actions = []
        for item_id, e in delta.new:
            actions.append(self._propose(item_id, e, cid, pid, rep, depth, cluster=True))
        for item_id, _, e in delta.modified:
            actions.append(self._propose(item_id, e, cid, pid, rep, depth, cluster=False))
        for item_id, prior in delta.absent:
            self.items[item_id].versions[prior].events.append(Event("absent", cid, pid, None, rep, None, prior))
            actions.append(MergeAction(item_id, prior, "reduced"))
        return actions

    def _propose(self, item_id, e: Entry, cid, pid, rep, depth, cluster) -> MergeAction:
        eff = bounded_confidence(e.confidence, rep, depth)
        ev = Event("contribute", cid, pid, e.confidence, rep, eff, e.content_hash)
        target = self._find_equivalent(item_id, e, cluster)
        if target is None:
            item = self.items.setdefault(item_id, Item(item_id))
            first = not item.versions
            item.versions[e.content_hash] = Version(e.content_type, e.content, e.content_hash, [ev])
            return MergeAction(item_id, e.content_hash, "created" if first else "versioned")
        t_item, v = target
        counted = self._counted(v)
        v.events.append(ev)
        if all(self.independent(cid, other) for other in counted):
            kind = "corroborated" if t_item == item_id else "clustered"
        else:
            kind = "corroboration_denied"
        return MergeAction(t_item, v.content_hash, kind)

    def _find_equivalent(self, item_id, e: Entry, cluster):
        eq = self.policy.equivalent
        item = self.items.get(item_id)
        if item is not None:
            for v in item.versions.values():
                if eq(v.content_type, v.content, e.content_type, e.content):
                    return item_id, v
        if cluster:
            for other in sorted(self.items):
                if other == item_id:
                    continue
                for v in self.items[other].versions.values():
                    if not self._version_quarantined(v) and eq(v.content_type, v.content, e.content_type, e.content):
                        return other, v
        return None

    def _counted(self, v: Version) -> list[str]:
        """Contributors whose contributions to v count toward corroboration: in order, each one
        counts only if independent of every one already counted (the section 5.4 guard)."""
        counted = []
        for ev in v.events:
            if ev.kind != "contribute":
                continue
            if all(self.independent(ev.contributor, o) for o in counted):
                counted.append(ev.contributor)
        return counted

    # ---------------------------------------------------------------- confidence, status, quarantine

    def quarantined_lineage(self) -> set[str]:
        out = set()
        for r in self.quarantined_roots:
            out |= {r} | self.descendants(r)
        return out

    def is_quarantined(self, cid: str) -> bool:
        return cid in self.quarantined_lineage()

    def _version_quarantined(self, v: Version, lineage: set | None = None) -> bool:
        lineage = self.quarantined_lineage() if lineage is None else lineage
        return any(ev.kind == "contribute" and ev.contributor in lineage for ev in v.events)

    def confidence(self, item_id: str, chash: str) -> int:
        """Replay the version's events. Contributions corroborate by noisy-OR, counted only across
        independent contributors; absence signals reduce multiplicatively and never reach zero.
        Events from a quarantined lineage are rolled back; a version they contributed to is
        quarantined and held at the quarantine value."""
        v = self._version(item_id, chash)
        lineage = self.quarantined_lineage()
        if self._version_quarantined(v, lineage):
            return self.policy.quarantine_value
        counted, c = [], 0
        for ev in v.events:
            if ev.contributor in lineage:
                continue
            if ev.kind == "contribute":
                if all(self.independent(ev.contributor, o) for o in counted):
                    counted.append(ev.contributor)
                    c = _noisy_or(c, ev.effective)
            else:
                cut = ev.reputation * self.policy.absence_weight // SCALE
                c = max(1, c * (SCALE - cut) // SCALE) if c > 0 else 0
        return c

    def status(self, item_id: str, chash: str) -> str:
        return "quarantined" if self._version_quarantined(self._version(item_id, chash)) else "active"

    def is_authoritative(self, item_id: str, chash: str) -> bool:
        """Section 7: quarantined and near-zero items MUST be treated as non-authoritative."""
        return (self.status(item_id, chash) == "active"
                and self.confidence(item_id, chash) >= self.policy.authoritative_floor)

    def current(self, item_id: str) -> Version | None:
        """The active version with the highest confidence; ties go to the earliest merged."""
        item = self.items.get(item_id)
        if item is None:
            return None
        best, best_c = None, -1
        for v in item.versions.values():
            if self.status(item_id, v.content_hash) != "active":
                continue
            c = self.confidence(item_id, v.content_hash)
            if c > best_c:
                best, best_c = v, c
        return best

    def quarantine(self, cid: str) -> list[tuple[str, str]]:
        """Section 5.4: quarantine a contributor and its derived lineage. A subtree operation: the
        rest of the store is untouched, nothing is deleted. Returns the versions now quarantined."""
        if cid not in self.contributors:
            raise NHEError(f"contributor {cid} is not registered")
        self.quarantined_roots.add(cid)
        return [(i, h) for i, item in sorted(self.items.items()) for h in item.versions
                if self.status(i, h) == "quarantined"]

    def _version(self, item_id: str, chash: str) -> Version:
        try:
            return self.items[item_id].versions[chash]
        except KeyError:
            raise NHEError(f"no version {chash} of item {item_id!r}") from None

    # ---------------------------------------------------------------- provenance (section 5.3)

    def trace(self, item_id: str, chash: str) -> list[dict]:
        """Every attribution on a version with the full chain of contributors behind it."""
        v = self._version(item_id, chash)
        return [{"kind": ev.kind, "contributor": ev.contributor, "lineage": self.ancestors(ev.contributor),
                 "proposal": ev.proposal, "base_confidence": ev.base_confidence,
                 "reputation": ev.reputation, "effective": ev.effective} for ev in v.events]

    def verify_provenance(self) -> bool:
        """Re-verify every attribution against the signed proposal it came from and every lineage
        edge against its derivation certificate. Any gap is a failure, not a pass."""
        for cid, c in self.contributors.items():
            if c.parent is not None:
                p = self.contributors.get(c.parent)
                if p is None or not p.public.verify(c.derivation_signature, TAG_DERIVE + c.public.key_hash()):
                    return False
        for pid, prop in self.proposals.items():
            body = TAG_DELTA + jcs({"contributor": prop["contributor"], "delta": prop["delta"]})
            c = self.contributors.get(prop["contributor"])
            if c is None or hexlower(sha3_256(body)) != pid or not c.public.verify(prop["signature"], body):
                return False
        for item in self.items.values():
            for v in item.versions.values():
                for ev in v.events:
                    prop = self.proposals.get(ev.proposal)
                    if prop is None or prop["contributor"] != ev.contributor:
                        return False
                    d = Delta.from_json(prop["delta"])
                    if ev.kind == "contribute":
                        hashes = {e.content_hash for _, e in d.new} | {e.content_hash for _, _, e in d.modified}
                    else:
                        hashes = {h for _, h in d.absent}
                    if ev.proposed_hash not in hashes:
                        return False
        return True
