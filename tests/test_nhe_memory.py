# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shi_agent/nhe/memory.py against draft-ruvalcaba-nhe-memory-00.

Expected digests are recomputed here with hashlib, json and unicodedata directly, never by calling
the function under test. Fixed-point arithmetic is checked against fractions.Fraction."""
from __future__ import annotations

import copy
import hashlib
import json
import unicodedata
from fractions import Fraction
from math import floor

import pytest

from shi_agent.nhe.common import HybridKey, NHEError
from shi_agent.nhe import memory as m

S = m.SCALE


def h3(b: bytes) -> str:
    return hashlib.sha3_256(b).hexdigest()


def ref_json(obj) -> bytes:
    # independent canonical JSON for ASCII keys and values: sorted members, no whitespace
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def ref_record_id(ct, ch, pairs) -> str:
    body = {"content_hash": ch, "content_type": ct, "relational_pairs": [list(p) for p in pairs]}
    return h3(b"nhe-memory-00/record-id\x00" + ref_json(body))


@pytest.fixture(scope="module")
def keys():
    return [HybridKey.generate() for _ in range(6)]


# =========================================================================== section 4.2 CANON

def test_text_is_nfc_utf8():
    decomposed, composed = "cafe\u0301", "caf\u00e9"
    want = h3(unicodedata.normalize("NFC", decomposed).encode("utf-8"))
    assert m.content_hash("text", decomposed) == want
    assert m.content_hash("text", composed) == want
    assert m.canon("text", decomposed) == "caf\u00e9".encode("utf-8")


def test_structured_is_sorted_compact_utf8():
    a = {"b": [1, "x", None, True], "a": {"z": 1, "y": "\u00e9"}}
    b = json.loads('{ "a" : {"y":"\u00e9", "z":1},\n "b":[1,"x",null,true] }')
    want = h3(ref_json(a))
    assert m.content_hash("structured", a) == want == m.content_hash("structured", b)


def test_binary_is_verbatim():
    blob = bytes(range(256))
    assert m.content_hash("binary", blob) == h3(blob)


@pytest.mark.parametrize("ct,content", [
    ("text", b"bytes"), ("structured", "a string"), ("structured", {"x": 1.5}),
    ("binary", "str"), ("image", b"x"), ("text", "\ud800")])
def test_canon_refuses_what_it_cannot_canonicalize(ct, content):
    with pytest.raises(NHEError):
        m.canon(ct, content)


# =========================================================================== section 4.1 record

def test_record_fields_and_content_address():
    a = m.build_record("text", "alpha")
    b = m.build_record("structured", {"k": "v"}, [a])
    assert a.content_hash == h3(b"alpha")
    assert a.record_id == ref_record_id("text", h3(b"alpha"), [])
    assert b.relational_pairs == (m.RelationalPair(a.record_id, a.content_hash),)
    assert b.record_id == ref_record_id("structured", h3(ref_json({"k": "v"})), [(a.record_id, a.content_hash)])
    assert m.validate_content(b) and m.validate_identity(b)


def test_duplicate_reference_refused():
    a = m.build_record("text", "alpha")
    with pytest.raises(NHEError):
        m.build_record("text", "beta", [a, a])


def test_json_round_trip_and_shape_refusals():
    st = m.RecordStore()
    a = st.write("binary", b"\x00\x01")
    b = st.write("text", "beta", [a.record_id])
    for rid in (a.record_id, b.record_id):
        rec = st.get(rid)
        assert m.MemoryRecord.from_json(json.loads(json.dumps(rec.to_json()))) == rec
    bad = st.get(b.record_id).to_json()
    bad["extra"] = 1
    with pytest.raises(NHEError):
        m.MemoryRecord.from_json(bad)
    bad = st.get(b.record_id).to_json()
    del bad["back_references"]
    with pytest.raises(NHEError):
        m.MemoryRecord.from_json(bad)
    bad = st.get(b.record_id).to_json()
    bad["record_id"] = bad["record_id"].upper()
    with pytest.raises(NHEError):
        m.MemoryRecord.from_json(bad)


# =========================================================================== sections 4.1 and 7: back-references

def test_back_reference_patched_and_excluded_from_integrity():
    st = m.RecordStore()
    a = st.write("text", "alpha")
    b = st.write("text", "beta", [a.record_id])
    a2 = st.get(a.record_id)
    assert a2.back_references == (m.BackReference(b.record_id, b.content_hash),)
    assert a2.record_id == a.record_id and a2.content_hash == a.content_hash
    assert m.validate_content(a2) and m.validate_identity(a2)


def test_forged_back_references_cause_no_tamper_report():
    st = m.RecordStore()
    a = st.write("text", "alpha")
    b = st.write("text", "beta", [a.record_id])
    raw = st.get(a.record_id).to_json()
    raw["back_references"].append({"record_id": "ab" * 32, "content_hash": "cd" * 32})
    raw["back_references"][0]["content_hash"] = "ee" * 32
    st.import_raw(raw)
    assert m.localize(st, a.record_id).verdict == "intact"
    assert m.localize(st, b.record_id).verdict == "intact"


# =========================================================================== section 4.3 frozen references

def test_reference_is_frozen_record_id_not_latest_on_subject():
    st = m.RecordStore()
    old = st.write("structured", {"subject": "weather", "value": "rain"})
    x = st.write("text", "I noted the weather", [old.record_id])
    newer = st.write("structured", {"subject": "weather", "value": "sun"})
    assert newer.record_id != old.record_id
    assert m.localize(st, x.record_id).verdict == "intact"
    assert st.get(x.record_id).relational_pairs[0].record_id == old.record_id


def test_validation_resolves_only_by_record_id_and_only_direct_references():
    st = m.RecordStore()
    a = st.write("text", "a")
    b = st.write("text", "b", [a.record_id])
    c = st.write("text", "c", [b.record_id])
    asked = []

    def resolve(rid):
        asked.append(rid)
        return st.get(rid)
    assert all(f.kind == "ok" for f in m.validate_relational(st.get(c.record_id), resolve))
    assert asked == [b.record_id]  # never a, never a query


def test_write_refuses_a_topic_instead_of_a_record_id():
    st = m.RecordStore()
    st.write("text", "a")
    with pytest.raises(NHEError):
        st.write("text", "b", ["latest:weather"])
    with pytest.raises(NHEError):
        st.write("text", "b", ["00" * 32])  # well-formed but not in the store


# =========================================================================== section 4.4 localization

def _chain():
    st = m.RecordStore()
    a = st.write("text", "alpha")
    b = st.write("text", "beta", [a.record_id])
    c = st.write("text", "gamma", [a.record_id])
    return st, a, b, c


def test_content_tamper_is_localized_to_the_tampered_node():
    st, a, b, c = _chain()
    raw = st.get(a.record_id).to_json()
    raw["content"] = "ALPHA"
    st.import_raw(raw)
    assert m.localize(st, a.record_id).verdict == "tampered"
    loc = m.localize(st, b.record_id)
    assert loc.verdict == "observing_upstream"
    assert [f.referenced_id for f in loc.upstream] == [a.record_id]
    assert loc.upstream[0].stored_hash == h3(b"alpha") and loc.upstream[0].recomputed_hash == h3(b"ALPHA")


def test_consistent_rewrite_of_content_and_hash_is_caught_and_corroborated():
    st, a, b, c = _chain()
    raw = st.get(a.record_id).to_json()
    raw["content"], raw["content_hash"] = "ALPHA", h3(b"ALPHA")
    st.import_raw(raw)
    assert m.validate_content(st.get(a.record_id))
    assert m.localize(st, a.record_id).verdict == "identity_mismatch"
    assert m.localize(st, b.record_id).verdict == "observing_upstream"
    cor = m.corroborate(st, a.record_id)
    assert cor.verdict == "referenced_altered"
    assert sorted(w for w, _ in cor.witnesses) == sorted([b.record_id, c.record_id])
    assert {h for _, h in cor.witnesses} == {h3(b"alpha")}


def test_altered_pointer_is_localized_to_the_pointing_record():
    st, a, b, c = _chain()
    raw = st.get(b.record_id).to_json()
    raw["relational_pairs"][0]["content_hash"] = "11" * 32
    st.import_raw(raw)
    assert m.localize(st, b.record_id).verdict == "identity_mismatch"
    assert m.localize(st, a.record_id).verdict == "intact"
    assert m.corroborate(st, a.record_id).verdict == "consistent"  # b no longer counts as a witness


def test_missing_referenced_record():
    st, a, b, c = _chain()
    del st._records[a.record_id]
    loc = m.localize(st, b.record_id)
    assert loc.verdict == "observing_upstream" and loc.upstream[0].kind == "missing"
    assert m.localize(st, a.record_id).verdict == "missing"


def test_write_refuses_to_reference_a_damaged_record():
    st, a, b, c = _chain()
    raw = st.get(a.record_id).to_json()
    raw["content"] = "ALPHA"
    st.import_raw(raw)
    with pytest.raises(NHEError):
        st.write("text", "delta", [a.record_id])


# =========================================================================== section 4.5 atomicity

def test_crash_between_commit_and_back_reference_patch_leaves_graph_valid():
    st = m.RecordStore()
    a = st.write("text", "alpha")
    b = st.write("text", "beta", [a.record_id], patch_back_references=False)
    assert st.get(a.record_id).back_references == ()
    assert m.localize(st, a.record_id).verdict == "intact"
    assert m.localize(st, b.record_id).verdict == "intact"
    assert st.repair_back_references() == 1
    assert st.repair_back_references() == 0
    assert st.patch_back_reference(b.record_id, a.record_id) is False
    assert len(st.get(a.record_id).back_references) == 1


def test_commit_refuses_incomplete_or_inconsistent_records():
    st = m.RecordStore()
    a = m.build_record("text", "alpha")
    with pytest.raises(NHEError):
        st.commit(m.MemoryRecord(a.record_id, "text", "other", a.content_hash))
    with pytest.raises(NHEError):
        st.commit(m.MemoryRecord("00" * 32, "text", "alpha", a.content_hash))
    with pytest.raises(NHEError):
        st.commit(m.MemoryRecord(a.record_id, "text", "alpha", a.content_hash, (),
                                 (m.BackReference("00" * 32, "00" * 32),)))
    st.commit(a)
    st.commit(a)  # idempotent
    assert list(st) == [a.record_id]
    with pytest.raises(NHEError):
        st.patch_back_reference(a.record_id, a.record_id)


# =========================================================================== section 7 attestation

def test_attestation(keys):
    k, other = keys[0], keys[1]
    st = m.RecordStore()
    a = st.write("text", "alpha")
    att = m.attest(a.record_id, k)
    assert att["identity_key_hash"] == h3(k.public.to_bytes())
    assert m.verify_attestation(a, att, k.public)
    assert not m.verify_attestation(a, att, other.public)
    forged = m.MemoryRecord(a.record_id, "text", "ALPHA", h3(b"ALPHA"))
    assert not m.verify_attestation(forged, att, k.public)
    bad = copy.deepcopy(att)
    bad["signature"]["ml-dsa-65"] = bad["signature"]["ml-dsa-65"][:-2] + ("00" if bad["signature"]["ml-dsa-65"][-2:] != "00" else "11")
    assert not m.verify_attestation(a, bad, k.public)


# =========================================================================== section 5.1 delta

def E(text, conf=S):
    return m.Entry("text", text, conf)


def test_compute_delta_classifies_new_modified_absent():
    base = {"a": E("A"), "b": E("B"), "c": E("C")}
    derived = {"a": E("A", 10), "b": E("B2"), "d": E("D")}
    d = m.compute_delta(base, derived)
    assert [i for i, _ in d.new] == ["d"]
    assert [(i, p) for i, p, _ in d.modified] == [("b", h3(b"B"))]
    assert d.absent == (("c", h3(b"C")),)
    body = sorted([[i, h3(t.encode())] for i, t in (("a", "A"), ("b", "B"), ("c", "C"))])
    assert d.base == h3(b"nhe-memory-00/slice\x00" + ref_json(body))


def test_delta_json_round_trip_and_refusals():
    d = m.compute_delta({"a": E("A")}, {"a": E("A2"), "b": m.Entry("binary", b"\x01", 5)})
    j = json.loads(json.dumps(d.to_json()))
    assert m.Delta.from_json(j) == d
    j["new"][0]["content_hash"] = "00" * 32
    with pytest.raises(NHEError):
        m.Delta.from_json(j)
    with pytest.raises(NHEError):
        m.Entry("text", "x", 0)
    with pytest.raises(NHEError):
        m.Entry("text", "x", S + 1)
    with pytest.raises(NHEError):
        m.compute_delta({"a": E("A")}, {"a": E("A")})  # nothing to propose


# =========================================================================== section 5.2 bounded merge

def _mem(keys, policy=None):
    sm = m.SharedMemory(policy)
    ids = [sm.register_root(k.public) for k in keys[:2]]
    return sm, ids


def _propose(sm, key, derived_from_ids, derived):
    base = sm.checkout(derived_from_ids)
    return sm.merge(m.sign_delta(m.compute_delta(base, derived), key))


def test_item_enters_at_reputation_bound_not_self_asserted(keys):
    sm, (a, _) = _mem(keys)
    rep = sm.reputation[a]
    assert rep == S // 2
    acts = _propose(sm, keys[0], [], {"x": E("fact", S)})
    assert acts == [m.MergeAction("x", h3(b"fact"), "created")]
    want = floor(Fraction(S) * Fraction(rep, S))
    assert sm.confidence("x", h3(b"fact")) == want < S


def test_bounded_confidence_arithmetic():
    for base, rep, dep in [(900_000, 333_333, S), (1, 1, S), (S, S, S), (777_777, 123_457, 500_000)]:
        want = floor(Fraction(base * rep, S * S) * S)
        want = floor(Fraction(want * dep, S))
        assert m.bounded_confidence(base, rep, dep) == want
        assert m.bounded_confidence(base, rep, dep) <= min(base, rep)
    with pytest.raises(NHEError):
        m.bounded_confidence(S, 0)


def test_depth_factor_policy_discounts_derived_contributors(keys):
    pol = m.MergePolicy(depth_factor=lambda d: S // (d + 1))
    sm = m.SharedMemory(pol)
    root = sm.register_root(keys[0].public)
    child = sm.register_derived(keys[1].public, root, m.derivation_certificate(keys[0], keys[1].public))
    _propose(sm, keys[1], [], {"x": E("child fact", S)})
    rep = sm.reputation[child]
    assert sm.confidence("x", h3(b"child fact")) == (S * rep // S) * (S // 2) // S


def test_signature_and_registration_are_enforced(keys):
    sm, (a, b) = _mem(keys)
    base = sm.checkout([])
    prop = m.sign_delta(m.compute_delta(base, {"x": E("fact", 100)}), keys[0])
    forged = copy.deepcopy(prop)
    forged["delta"]["new"][0]["base_confidence"] = S
    with pytest.raises(NHEError):
        sm.merge(forged)
    swapped = copy.deepcopy(prop)
    swapped["contributor"] = b
    with pytest.raises(NHEError):
        sm.merge(swapped)
    stranger = m.sign_delta(m.compute_delta(base, {"y": E("fact")}), keys[5])
    with pytest.raises(NHEError):
        sm.merge(stranger)
    assert sm.items == {}
    sm.merge(prop)
    assert "x" in sm.items


def test_delta_must_match_an_issued_slice(keys):
    sm, (a, b) = _mem(keys)
    _propose(sm, keys[0], [], {"x": E("one")})
    fake_base = {"x": E("not what the store had")}
    with pytest.raises(NHEError):
        sm.merge(m.sign_delta(m.compute_delta(fake_base, {"x": E("two")}), keys[0]))
    base = sm.checkout(["x"])
    good = m.compute_delta(base, {"x": E("two")})
    lie = m.Delta(good.base, (), (("x", "22" * 32, E("two")),))
    with pytest.raises(NHEError):
        sm.merge(m.sign_delta(lie, keys[0]))


def test_absence_is_a_confidence_reduction_never_a_deletion(keys):
    sm, (a, b) = _mem(keys)
    _propose(sm, keys[0], [], {"x": E("keep me")})
    hx = h3(b"keep me")
    before = sm.confidence("x", hx)
    acts = _propose(sm, keys[1], ["x"], {})
    assert acts == [m.MergeAction("x", hx, "reduced")]
    rb = sm.reputation[b]
    assert sm.confidence("x", hx) == floor(Fraction(before) * (1 - Fraction(rb * (S // 2) // S, S)))
    for _ in range(40):
        _propose(sm, keys[1], ["x"], {})
    assert "x" in sm.items and hx in sm.items["x"].versions
    assert sm.confidence("x", hx) >= 1
    assert not sm.is_authoritative("x", hx)


def test_modification_keeps_the_prior_version(keys):
    sm, (a, b) = _mem(keys)
    _propose(sm, keys[0], [], {"x": E("v1")})
    acts = _propose(sm, keys[1], ["x"], {"x": E("v2")})
    assert acts == [m.MergeAction("x", h3(b"v2"), "versioned")]
    assert set(sm.items["x"].versions) == {h3(b"v1"), h3(b"v2")}


def test_independent_corroboration_and_clustering(keys):
    sm, (a, b) = _mem(keys)
    _propose(sm, keys[0], [], {"x": E("shared fact", 800_000)})
    acts = _propose(sm, keys[1], [], {"y": E("shared fact", 600_000)})
    hx = h3(b"shared fact")
    assert acts == [m.MergeAction("x", hx, "clustered")]
    assert "y" not in sm.items
    e1 = Fraction(800_000 * sm.reputation[a] // S, S)
    e2 = Fraction(600_000 * sm.reputation[b] // S, S)
    assert sm.confidence("x", hx) == floor((1 - (1 - e1) * (1 - e2)) * S)


# =========================================================================== section 5.4 independence guard

def _family(keys, policy=None):
    sm = m.SharedMemory(policy)
    root = sm.register_root(keys[0].public)
    c1 = sm.register_derived(keys[1].public, root, m.derivation_certificate(keys[0], keys[1].public))
    c2 = sm.register_derived(keys[2].public, root, m.derivation_certificate(keys[0], keys[2].public))
    g = sm.register_derived(keys[3].public, c1, m.derivation_certificate(keys[1], keys[3].public))
    out = sm.register_root(keys[4].public)
    return sm, root, c1, c2, g, out


def test_independence_definition(keys):
    sm, root, c1, c2, g, out = _family(keys)
    assert not sm.independent(root, c1) and not sm.independent(c1, root)
    assert not sm.independent(g, root)
    assert not sm.independent(root, root)
    assert sm.independent(root, out) and sm.independent(g, out)
    assert not sm.independent(c1, c2)  # siblings: default policy closes the gap
    literal, root, c1, c2, g, out = _family(keys, m.MergePolicy(common_ancestor_is_dependent=False))
    assert literal.independent(c1, c2)  # the draft's literal rule admits sibling corroboration
    near, root, c1, c2, g, out = _family(keys, m.MergePolicy(lineage_distance=1))
    assert near.independent(g, root)  # beyond the configured distance
    assert not near.independent(g, c1)
    with pytest.raises(NHEError):
        m.SharedMemory(m.MergePolicy(lineage_distance=0))


def test_derived_contributor_cannot_manufacture_corroboration(keys):
    sm, root, c1, c2, g, out = _family(keys)
    _propose(sm, keys[0], [], {"x": E("self serving claim")})
    hx = h3(b"self serving claim")
    alone = sm.confidence("x", hx)
    assert _propose(sm, keys[1], [], {"y": E("self serving claim")}) == [m.MergeAction("x", hx, "corroboration_denied")]
    assert _propose(sm, keys[0], ["x"], {"x": E("self serving claim v2")})[0].action == "versioned"
    assert sm.confidence("x", hx) == alone
    assert _propose(sm, keys[4], [], {"z": E("self serving claim")})[0].action == "clustered"
    assert sm.confidence("x", hx) > alone


def test_derivation_certificate_is_checked(keys):
    sm = m.SharedMemory()
    root = sm.register_root(keys[0].public)
    with pytest.raises(NHEError):
        sm.register_derived(keys[1].public, root, m.derivation_certificate(keys[2], keys[1].public))
    with pytest.raises(NHEError):
        sm.register_derived(keys[1].public, "00" * 32, m.derivation_certificate(keys[0], keys[1].public))


# =========================================================================== section 5.4 quarantine

def test_lineage_quarantine_is_a_subtree_operation_with_rollback(keys):
    sm, root, c1, c2, g, out = _family(keys)
    _propose(sm, keys[4], [], {"good": E("good fact")})
    hg = h3(b"good fact")
    clean = sm.confidence("good", hg)
    _propose(sm, keys[3], ["good"], {"bad": E("planted")})  # g plants and signals absence of good
    hb = h3(b"planted")
    assert sm.confidence("good", hg) < clean
    _propose(sm, keys[2], [], {"other": E("sibling fact")})
    ho = h3(b"sibling fact")
    q = sm.quarantine(c1)
    assert q == [("bad", hb)]
    assert sm.status("bad", hb) == "quarantined"
    assert sm.confidence("bad", hb) == sm.policy.quarantine_value
    assert not sm.is_authoritative("bad", hb)
    assert sm.confidence("good", hg) == clean          # the lineage's absence signal is rolled back
    assert sm.status("other", ho) == "active"          # c2 is not in c1's lineage
    assert "bad" in sm.items and hb in sm.items["bad"].versions  # marked, not discarded
    with pytest.raises(NHEError):
        _propose(sm, keys[3], [], {"more": E("more")})
    with pytest.raises(NHEError):
        sm.register_derived(keys[5].public, c1, m.derivation_certificate(keys[1], keys[5].public))


# =========================================================================== section 5.3 provenance

def test_provenance_traces_lineage_and_reverifies(keys):
    sm, root, c1, c2, g, out = _family(keys)
    _propose(sm, keys[3], [], {"x": E("fact")})
    t = sm.trace("x", h3(b"fact"))
    assert t[0]["contributor"] == g and t[0]["lineage"] == [c1, root]
    assert t[0]["contributor"] == h3(keys[3].public.to_bytes())
    assert sm.verify_provenance()
    pid = t[0]["proposal"]
    sm.proposals[pid] = copy.deepcopy(sm.proposals[pid])
    sm.proposals[pid]["delta"]["new"][0]["base_confidence"] = 1
    assert not sm.verify_provenance()


# =========================================================================== section 5.2 pluggable reputation

def test_default_reputation_policy_is_an_ema():
    pol = m.EmaReputation()
    r = pol.initial()
    r1 = pol.update(r, "accepted")
    assert r1 == r + (50_000 * (S - r)) // S
    r2 = pol.update(r1, "contradicted")
    assert r2 == r1 + (200_000 * (0 - r1)) // S
    assert pol.update(1, "contradicted") == 1  # stays inside (0, 1]
    with pytest.raises(NHEError):
        pol.update(r, "liked")


def test_reputation_policy_is_pluggable(keys):
    class Fixed:
        def initial(self):
            return 250_000

        def update(self, current, outcome):
            return 0 if outcome == "zero" else current
    sm, (a, b) = _mem(keys, m.MergePolicy(reputation=Fixed()))
    assert sm.reputation[a] == 250_000
    _propose(sm, keys[0], [], {"x": E("fact")})
    assert sm.confidence("x", h3(b"fact")) == 250_000
    with pytest.raises(NHEError):
        sm.record_outcome(a, "zero")  # a policy may not produce a reputation outside (0, 1]
