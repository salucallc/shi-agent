# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shi_agent/nhe/audit.py against draft-ruvalcaba-nhe-audit-00.

Expected values are either read out of the draft text by code or recomputed here with hashlib and
struct directly; none is typed in as a literal.
"""
import dataclasses
import hashlib
import json
import re
import struct
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from shi_agent.nhe import audit as A
from shi_agent.nhe.common import HybridKey, NHEError

SPEC = (Path(__file__).resolve().parent.parent / "specs" / "draft-ruvalcaba-nhe-audit-00.txt").read_text("utf-8")


# --------------------------------------------------------------------------- independent reference

def ref_field(v, kind):
    if v is None:
        return struct.pack(">Q", 2 ** 64 - 1)
    if kind == "u64":
        p = v.to_bytes(8, "big")
    elif kind == "str":
        p = v.encode("utf-8")
    else:
        p = bytes(v)
    return len(p).to_bytes(8, "big") + p


REF_KINDS = {"entry_index": "u64", "token_count": "u64", "byte_count": "u64",
             "content_hash": "raw", "prev_hash": "raw"}


def ref_entry_hash(d, order):
    pre = b"".join(ref_field(d[n], REF_KINDS.get(n, "str")) for n in order)
    return hashlib.sha3_256(pre).digest()


def ref_genesis(subject):
    b = subject.encode()
    return hashlib.sha3_256(len(b).to_bytes(8, "big") + b).digest()


def draft_field_order():
    block = SPEC[SPEC.index("entry = {"):SPEC.index("entry_hash = HASH")]
    return tuple(re.findall(r"^\s+([a-z_]+)\s+:", block, re.M))


@pytest.fixture(scope="module")
def key():
    return HybridKey.generate()


@pytest.fixture
def subject(key):
    return A.subject_id_for(key.public)


@pytest.fixture
def chain(subject):
    c = A.AuditChain(subject, A.ContentVault())
    c.append(request_id="r1", capture_mode="reasoning", content_mode="full", content=b"secret thought",
             provider="prov", model="m-1", token_count=3, tokenizer_id="tok-v1")
    c.append(request_id="r1", capture_mode="action", content_mode="hash-only", content=b"rm -rf build")
    c.append(request_id="r2", capture_mode="reasoning", content_mode="none", byte_count=42,
             provider="prov", model="m-1", token_count=9)
    c.append(request_id="r2", capture_mode="action", content_mode="full", content=b"",
             provider="", model=None)
    return c


# --------------------------------------------------------------------------- Section 4.1 and 4.2

def test_fields_match_the_draft_exactly():
    assert A.FIELD_NAMES == draft_field_order()
    assert len(A.FIELD_NAMES) == 13


def test_sentinel_is_the_drafts():
    m = re.search(r"sentinel of (0x[0-9A-F]+)", SPEC)
    assert A.ABSENT == int(m.group(1), 16)
    assert A.canon_field(None, "str") == int(m.group(1), 16).to_bytes(8, "big")


def test_absent_differs_from_empty():
    assert A.canon_field(None, "str") != A.canon_field("", "str")
    assert A.canon_field("", "str") == bytes(8)


def test_length_prefix_removes_concatenation_ambiguity():
    assert A.canon_field("ab", "str") + A.canon_field("c", "str") != \
        A.canon_field("a", "str") + A.canon_field("bc", "str")


def test_integers_fixed_width(subject):
    assert A.canon_field(1, "u64") == struct.pack(">QQ", 8, 1)
    for bad in (-1, 2 ** 64, True, "1"):
        with pytest.raises(NHEError):
            A.canon_field(bad, "u64")


def test_entry_hash_matches_independent_recomputation(chain):
    order = draft_field_order()
    for e in chain.entries:
        d = {n: getattr(e, n) for n in order}
        assert e.entry_hash() == ref_entry_hash(d, order)


def test_null_and_empty_entries_hash_differently(chain):
    e = chain.entries[3]
    assert e.provider == "" and e.model is None
    swapped = dataclasses.replace(e, provider=None, model="")
    assert swapped.entry_hash() != e.entry_hash()


@pytest.mark.parametrize("name,value", [
    ("entry_index", 7), ("request_id", "rX"), ("timestamp", "2026-01-01T00:00:00.000000001Z"),
    ("provider", "other"), ("model", "m-2"), ("content_hash", bytes(32)), ("token_count", 4),
    ("byte_count", 99), ("tokenizer_id", "tok-v2"), ("capture_mode", "action"),
    ("content_mode", "hash-only"), ("prev_hash", bytes(32)),
])
def test_every_bound_field_breaks_the_chain(chain, name, value):
    entries = chain.entries
    entries[0] = dataclasses.replace(entries[0], **{name: value})
    with pytest.raises(NHEError):
        A.verify_range(entries)


def test_subject_change_breaks_the_chain(chain):
    other = A.subject_id_for(HybridKey.generate().public)
    entries = chain.entries
    entries[1] = dataclasses.replace(entries[1], subject_id=other)
    with pytest.raises(NHEError):
        A.verify_range(entries)


def test_timestamp_is_nanosecond_rfc3339(chain):
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z", chain.entries[0].timestamp)
    for bad in ("2026-01-01T00:00:00.000000Z", "2026-01-01T00:00:00.000000000+00:00",
                "2026-13-01T00:00:00.000000000Z", None):
        with pytest.raises(NHEError):
            A.check_timestamp(bad)


def test_enums_refuse_unknown(chain):
    e = chain.entries[0]
    for kw in ({"capture_mode": "thought"}, {"content_mode": "partial"}):
        with pytest.raises(NHEError):
            dataclasses.replace(e, **kw).validate()


def test_token_count_needs_provenance(chain):
    e = dataclasses.replace(chain.entries[0], provider=None, tokenizer_id=None)
    with pytest.raises(NHEError):
        e.validate()


def test_dict_round_trip_and_stored_hash(chain):
    d = chain.entries[0].to_dict()
    d["entry_hash"] = chain.entries[0].entry_hash().hex()
    assert A.AuditEntry.from_dict(json.loads(json.dumps(d))) == chain.entries[0]
    d["model"] = "forged"
    with pytest.raises(NHEError):
        A.AuditEntry.from_dict(d)


def test_from_dict_refuses_missing_and_extra(chain):
    d = chain.entries[0].to_dict()
    del d["byte_count"]
    with pytest.raises(NHEError):
        A.AuditEntry.from_dict(d)
    d = chain.entries[0].to_dict()
    d["content"] = "x"
    with pytest.raises(NHEError):
        A.AuditEntry.from_dict(d)


# --------------------------------------------------------------------------- Section 4.3

def test_genesis_anchor_is_hash_of_canon_subject(chain, subject):
    assert chain.entries[0].prev_hash == ref_genesis(subject) == A.genesis_anchor(subject)


def test_linkage(chain):
    es = chain.entries
    for a, b in zip(es, es[1:]):
        assert b.prev_hash == a.entry_hash()
    assert A.verify_range(es) == es[-1].entry_hash() == chain.head()


def test_chain_cannot_be_transplanted(chain):
    other = A.subject_id_for(HybridKey.generate().public)
    moved = [dataclasses.replace(e, subject_id=other) for e in chain.entries]
    with pytest.raises(NHEError):
        A.verify_range(moved)


def test_reorder_and_omission_detected(chain):
    es = chain.entries
    with pytest.raises(NHEError):
        A.verify_range([es[0], es[2], es[1], es[3]])
    with pytest.raises(NHEError):
        A.verify_range([es[0], es[2], es[3]])


def test_mid_range_needs_anchor(chain):
    es = chain.entries
    with pytest.raises(NHEError):
        A.verify_range(es[2:])
    assert A.verify_range(es[2:], anchor=es[1].entry_hash()) == es[-1].entry_hash()
    with pytest.raises(NHEError):
        A.verify_range(es[2:], anchor=es[0].entry_hash())
    with pytest.raises(NHEError):
        A.verify_range([])


def test_single_writer_under_concurrency(subject, monkeypatch):
    # Widen the window between reading the head and appending, so a missing lock shows as a fork.
    import time as _time
    real = A.now_rfc3339_ns
    monkeypatch.setattr(A, "now_rfc3339_ns", lambda: (_time.sleep(0.0005), real())[1])
    c = A.AuditChain(subject)
    def work(i):
        for j in range(25):
            c.append(request_id=f"t{i}-{j}", capture_mode="action", content_mode="hash-only", content=b"x")
    ts = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(c) == 200
    c.verify()
    assert [e.entry_index for e in c.entries] == list(range(200))


def test_compare_and_set(subject):
    c = A.AuditChain(subject)
    h0 = c.head()
    c.append(request_id="a", capture_mode="action", content_mode="none", byte_count=0, expected_head=h0)
    with pytest.raises(NHEError):
        c.append(request_id="b", capture_mode="action", content_mode="none", byte_count=0, expected_head=h0)
    assert len(c) == 1


# --------------------------------------------------------------------------- Section 5

def test_content_hash_and_byte_count(chain):
    e = chain.entries[0]
    assert e.content_hash == hashlib.sha3_256(b"secret thought").digest()
    assert e.byte_count == len(b"secret thought")


def test_content_modes(chain):
    assert [e.content_mode for e in chain.entries] == ["full", "hash-only", "none", "full"]
    assert chain.entries[2].content_hash is None
    assert [chain.content_state(i) for i in range(4)] == ["stored", "hash-only", "none", "stored"]


def test_none_mode_rules(subject):
    c = A.AuditChain(subject)
    with pytest.raises(NHEError):
        c.append(request_id="a", capture_mode="action", content_mode="none")
    with pytest.raises(NHEError):
        c.append(request_id="a", capture_mode="action", content_mode="none", content=b"x", byte_count=1)
    with pytest.raises(NHEError):
        c.append(request_id="a", capture_mode="action", content_mode="hash-only", content=b"x", byte_count=2)
    with pytest.raises(NHEError):
        c.append(request_id="a", capture_mode="action", content_mode="full", content=b"x")  # no vault


def test_redaction_keeps_the_chain(chain):
    chain.grant("ops", A.CONTENT)
    head_before = chain.head()
    assert chain.read_content("ops", 0) == b"secret thought"
    chain.redact(0)
    assert chain.content_state(0) == "redacted"
    with pytest.raises(NHEError):
        chain.read_content("ops", 0)
    assert chain.verify() == head_before


def test_deleting_a_bound_field_is_not_redaction(chain):
    es = chain.entries
    es[0] = dataclasses.replace(es[0], content_hash=None, content_mode="none")
    with pytest.raises(NHEError):
        A.verify_range(es)


def test_aead_binds_entry_hash(chain):
    v = chain.vault
    s0 = chain._slots[0].sealed
    eh0, eh3 = chain.entries[0].entry_hash(), chain.entries[3].entry_hash()
    # independent decrypt with the entry hash as AAD
    assert AESGCM(v._keys[s0.key_id]).decrypt(s0.nonce, s0.ciphertext, eh0) == b"secret thought"
    with pytest.raises(NHEError):
        v.open(eh3, s0)
    # transplant the ciphertext into another entry's slot: refused on read
    chain.grant("ops", A.CONTENT)
    chain._slots[3].sealed = s0
    with pytest.raises(NHEError):
        chain.read_content("ops", 3)


def test_nonce_cap_forces_rotation():
    v = A.ContentVault(max_records_per_key=2)
    eh = bytes(32)
    a, b = v.seal(eh, b"1"), v.seal(eh, b"2")
    assert a.nonce != b.nonce and len(a.nonce) == 12
    with pytest.raises(NHEError):
        v.seal(eh, b"3")
    v.rotate()
    c = v.seal(eh, b"3")
    assert c.key_id != a.key_id
    assert v.open(eh, a) == b"1" and v.open(eh, c) == b"3"
    for bad in (0, 2 ** 32 + 1, True):
        with pytest.raises(NHEError):
            A.ContentVault(max_records_per_key=bad)


# --------------------------------------------------------------------------- Section 6

def test_scopes_are_separate(chain):
    chain.grant("auditor", A.PROOF)
    chain.grant("dpo", A.CONTENT)
    chain.prove("auditor", 0)
    with pytest.raises(NHEError):
        chain.read_content("auditor", 0)
    with pytest.raises(NHEError):
        chain.prove("dpo", 0)
    with pytest.raises(NHEError):
        chain.prove("nobody", 0)
    with pytest.raises(NHEError):
        chain.grant("x", "admin")


def test_proof_without_exposing(chain, key):
    chain.grant("auditor", A.PROOF)
    for i in range(len(chain)):
        p = chain.prove("auditor", i)
        assert b"secret thought" not in json.dumps(p.to_dict()).encode()
        got = A.verify_proof(p, trusted_head=chain.head())
        assert got == chain.entries[i]
        assert A.verify_proof(p, signed_head=chain.sign_head(key), public=key.public) == chain.entries[i]


def test_proof_needs_trust_and_detects_tamper(chain, key):
    chain.grant("auditor", A.PROOF)
    p = chain.prove("auditor", 2)
    with pytest.raises(NHEError):
        A.verify_proof(p)
    with pytest.raises(NHEError):
        A.verify_proof(p, trusted_head=bytes(32))
    forged = dataclasses.replace(p, entries=(p.entries[0], dataclasses.replace(p.entries[1], model="m-9"))
                                 + p.entries[2:])
    with pytest.raises(NHEError):
        A.verify_proof(forged, trusted_head=chain.head())


def test_head_signature(chain, key):
    h = chain.sign_head(key)
    A.verify_head(h, key.public)
    stranger = HybridKey.generate()
    with pytest.raises(NHEError):
        A.verify_head(h, stranger.public)
    with pytest.raises(NHEError):
        chain.sign_head(stranger)
    bad = dataclasses.replace(h, entry_index=h.entry_index - 1)
    with pytest.raises(NHEError):
        A.verify_head(bad, key.public)


# --------------------------------------------------------------------------- Sections 7 and 10

def test_reconcile_reports_gaps_and_divergence(chain):
    es = chain.entries
    assert A.reconcile(es, es).clean
    r = A.reconcile(es, es[:2])
    assert r.missing_remote == (2, 3) and not r.clean
    other = A.AuditChain(chain.subject_id)
    other.append(request_id="z", capture_mode="action", content_mode="none", byte_count=1)
    assert A.reconcile(es, other.entries).diverged_at == 0


def relink(entries, first_prev):
    out, prev = [], first_prev
    for e in entries:
        e = dataclasses.replace(e, prev_hash=prev)
        out.append(e)
        prev = e.entry_hash()
    return out


def test_genesis_anchor_must_be_verified(chain, subject):
    assert A.verify_range(relink(chain.entries, ref_genesis(subject)))
    other = A.subject_id_for(HybridKey.generate().public)
    for wrong in (ref_genesis(other), bytes(32)):
        with pytest.raises(NHEError):
            A.verify_range(relink(chain.entries, wrong))


def test_head_signed_by_a_non_subject_key_is_refused(chain):
    stranger = HybridKey.generate()
    # the chain refuses to sign with the stranger's key, so forge the head by hand
    es = chain.entries
    msg = A.head_message(chain.subject_id, len(es) - 1, chain.head())
    forged = A.SignedHead(chain.subject_id, len(es) - 1, chain.head(), stranger.sign(msg))
    assert stranger.public.verify(forged.signature, msg)
    with pytest.raises(NHEError):
        A.verify_head(forged, stranger.public)
