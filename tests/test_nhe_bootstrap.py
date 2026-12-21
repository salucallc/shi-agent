# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shi_agent/nhe/bootstrap.py, draft-ruvalcaba-nhe-bootstrap-00.

Expected values are recomputed here independently (hashlib, hmac and json directly), or extracted
from the draft text in specs/. None is typed in as a literal.
"""
import hashlib
import hmac
import json
import re
from pathlib import Path

import pytest

from shi_agent.nhe import bootstrap as b
from shi_agent.nhe.common import HybridKey, NHEError

SPEC = Path(__file__).resolve().parent.parent / "specs" / "draft-ruvalcaba-nhe-bootstrap-00.txt"
MASTER = hashlib.sha256(b"test master secret for the coordinator").digest()


# --------------------------------------------------------------------------- independent references

def ref_hkdf_sha256(ikm, salt, info, length):
    """RFC 5869 section 2, written out with hmac, independent of the cryptography package."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def ref_canonical(obj):
    """For ASCII keys and integer/string values, RFC 8785 equals sorted keys with no whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def eid_of(n):
    return hashlib.sha3_256(f"entity {n}".encode()).hexdigest()


def manifest(eid=None, **over):
    m = {"entity_id": eid or eid_of(1),
         "resources": {"cpu_cores": 8, "memory_mib": 16384, "gpu_count": 1},
         "actions": [{"class": "text", "physical": False}, {"class": "arm.move", "physical": True}],
         "inference": [{"capability": "llm.chat", "tokens_per_second": 40}],
         "network": {"egress": "restricted"}}
    m.update(over)
    return m


ACTUATE = ("actuate", "arm.move")
CHAT = ("reason", "chat")


def policy():
    return b.TierPolicy([
        b.Tier("actuator", {ACTUATE, CHAT}, 5, min_resources={"cpu_cores": 4, "gpu_count": 1},
               required_capabilities={"action:arm.move"}, min_tokens_per_second=20),
        b.Tier("reasoner", {CHAT}, 30, min_resources={"cpu_cores": 2}),
    ])


def coordinator(**kw):
    return b.Coordinator(MASTER, policy(), **kw)


def mac_handshake(c, m):
    prov = c.provision(b.RegistrationRequest(m), channel_mutually_authenticated=True)
    return prov, c.complete(b.sign_manifest_mac(m, prov.key))


@pytest.fixture(scope="module")
def hkey():
    return HybridKey.generate()


# --------------------------------------------------------------------------- draft text extraction

def test_six_steps_match_the_draft_text():
    text = SPEC.read_text(encoding="utf-8")
    start = text.index("\n6.  The Bootstrap Handshake\n")              # the heading, not the contents line
    sec = text[start:text.index("\n7.  Dispatch Gating", start)]
    numbered = [int(n) for n in re.findall(r"^\s{3}(\d)\.\s{2}", sec, re.M)]
    assert numbered == [s[0] for s in b.HANDSHAKE_STEPS]
    assert "mutually authenticated" in sec
    # the steps the draft binds to the mutually authenticated channel are the ones marked deferred
    transport = [s[0] for s in b.HANDSHAKE_STEPS if s[3]]
    assert transport == [2, 3]


def test_excluded_fields_are_the_ones_the_draft_names():
    text = " ".join(SPEC.read_text(encoding="utf-8").split())
    assert "with the signature and signature- method fields excluded from the signed content" in text
    assert set(b.SIGNATURE_FIELDS) == {"signature", "signature_method"}


# --------------------------------------------------------------------------- Section 4

def test_signed_content_is_canonical_and_excludes_signature_fields():
    m = manifest()
    signed = {**m, "signature_method": "hmac-sha256", "signature": "00" * 32}
    assert b.signed_content(signed) == ref_canonical(m)
    # member order does not matter
    assert b.signed_content(dict(reversed(list(m.items())))) == ref_canonical(m)


def test_manifest_required_fields_and_shapes():
    for k in b.REQUIRED_FIELDS:
        m = manifest()
        del m[k]
        with pytest.raises(NHEError, match=k):
            b.validate_manifest(m)
    bad = [
        manifest(entity_id="AB" * 32),
        manifest(resources={"cpu_cores": -1}),
        manifest(resources={"cpu_cores": True}),
        manifest(resources={"ram_gib": 1.5}),
        manifest(actions=[{"class": "arm.move"}]),                       # physical omitted
        manifest(actions=[{"class": "x", "physical": False}] * 2),       # duplicate
        manifest(inference=[{"capability": "llm", "tokens_per_second": 1.0}]),
        manifest(network=[]),
        manifest(extension={"ratio": 0.5}),                               # floats refused anywhere
    ]
    for m in bad:
        with pytest.raises(NHEError):
            b.validate_manifest(m)
    b.validate_manifest(manifest(extension={"vendor": "x"}))             # extensible


def test_build_manifest_refuses_reserved_extension_names():
    m = manifest()
    with pytest.raises(NHEError):
        b.build_manifest(m["entity_id"], m["resources"], m["actions"], m["inference"], m["network"],
                         signature="x")
    built = b.build_manifest(m["entity_id"], m["resources"], m["actions"], m["inference"], m["network"])
    assert built == m


def test_mac_signature_recomputed_independently():
    key = b.derive_entity_key(MASTER, eid_of(1))
    s = b.sign_manifest_mac(manifest(), key)
    assert s["signature_method"] == "hmac-sha256"
    assert s["signature"] == hmac.new(key, ref_canonical(manifest()), hashlib.sha256).hexdigest()
    assert b.verify_manifest(s, mac_key=key) is s


def test_mac_tamper_and_wrong_key_refused():
    key = b.derive_entity_key(MASTER, eid_of(1))
    s = b.sign_manifest_mac(manifest(), key)
    t = json.loads(json.dumps(s))
    t["resources"]["gpu_count"] = 4
    with pytest.raises(NHEError):
        b.verify_manifest(t, mac_key=key)
    with pytest.raises(NHEError):
        b.verify_manifest(s, mac_key=b.derive_entity_key(MASTER, eid_of(2)))


def test_identity_knot_manifest_under_another_identity_refused():
    """Section 6: a manifest cannot be presented under one identity but signed as another."""
    key1 = b.derive_entity_key(MASTER, eid_of(1))
    forged = b.sign_manifest_mac(manifest(eid=eid_of(2)), key1)
    with pytest.raises(NHEError):
        b.verify_manifest(forged, mac_key=b.derive_entity_key(MASTER, eid_of(2)))


def test_hybrid_signature_and_binding(hkey):
    eid = hkey.public.key_hash().hex()
    assert eid == hashlib.sha3_256(hkey.public.to_bytes()).hexdigest()
    s = b.sign_manifest_hybrid(manifest(eid=eid), hkey)
    assert b.verify_manifest(s, public=hkey.public) is s
    t = json.loads(json.dumps(s))
    t["network"]["egress"] = "open"
    with pytest.raises(NHEError):
        b.verify_manifest(t, public=hkey.public)
    with pytest.raises(NHEError):
        b.sign_manifest_hybrid(manifest(eid=eid_of(1)), hkey)


def test_verify_refuses_ambiguous_inputs(hkey):
    key = b.derive_entity_key(MASTER, eid_of(1))
    s = b.sign_manifest_mac(manifest(), key)
    with pytest.raises(NHEError):
        b.verify_manifest(s)
    with pytest.raises(NHEError):
        b.verify_manifest(s, mac_key=key, public=hkey.public)
    with pytest.raises(NHEError):
        b.verify_manifest(s, public=hkey.public)              # method and key kind disagree
    with pytest.raises(NHEError):
        b.verify_manifest({**s, "signature_method": "hmac-md5"}, mac_key=key)
    with pytest.raises(NHEError):
        b.verify_manifest(b.unsigned(s), mac_key=key)


# --------------------------------------------------------------------------- Section 6 step 3: HKDF

def test_hkdf_matches_rfc5869_reference():
    eid = eid_of(7)
    want = ref_hkdf_sha256(MASTER, b.HKDF_SALT, b.HKDF_INFO_PREFIX + eid.encode(), b.KEY_LEN)
    assert b.derive_entity_key(MASTER, eid) == want
    assert b.derive_entity_key(MASTER, eid_of(8)) != want


def test_hkdf_refuses_weak_master_and_bad_identifier():
    with pytest.raises(NHEError):
        b.derive_entity_key(b"short", eid_of(1))
    with pytest.raises(NHEError):
        b.derive_entity_key(MASTER, "not-an-identifier")


# --------------------------------------------------------------------------- Section 5: tiers

def test_classification_highest_tier_first():
    p = policy()
    assert p.classify(manifest()).name == "actuator"
    no_arm = manifest(actions=[{"class": "text", "physical": False}])
    assert p.classify(no_arm).name == "reasoner"
    slow = manifest(inference=[{"capability": "llm.chat", "tokens_per_second": 5}])
    assert p.classify(slow).name == "reasoner"


def test_undeclared_resource_does_not_meet_threshold():
    m = manifest(resources={"cpu_cores": 8})                       # gpu_count undeclared
    assert policy().classify(m).name == "reasoner"
    with pytest.raises(NHEError, match="unclassifiable"):
        policy().classify(manifest(resources={}))


def test_constraint_manifest_pairs_manifest_and_matrix():
    cm = b.constrain(manifest(), policy())
    assert cm.tier == "actuator" and cm.permission_matrix == {ACTUATE, CHAT}
    assert cm.canonical() == ref_canonical(cm.to_json())


def test_tier_and_policy_validation():
    with pytest.raises(NHEError):
        b.Tier("t", {("a",)}, 5)
    with pytest.raises(NHEError):
        b.Tier("t", set(), 0)
    with pytest.raises(NHEError):
        b.Tier("t", set(), 5, required_capabilities={"gpu"})
    with pytest.raises(NHEError):
        b.TierPolicy([])
    with pytest.raises(NHEError):
        b.TierPolicy([b.Tier("t", set(), 5), b.Tier("t", set(), 6)])


# --------------------------------------------------------------------------- Section 6: handshake

def test_full_mac_handshake():
    c = coordinator()
    prov, reg = mac_handshake(c, manifest())
    assert prov.key == ref_hkdf_sha256(MASTER, b.HKDF_SALT, b.HKDF_INFO_PREFIX + eid_of(1).encode(), 32)
    assert prov.poll_interval_seconds == 5 and prov.provisional_tier == "actuator"
    assert prov.namespace == "nhe/" + eid_of(1)
    assert reg.constraint.tier == "actuator" and reg.status == "active"
    assert reg.key_id == prov.key_id and prov.key.hex() not in json.dumps(reg.to_record())
    assert c.registry[eid_of(1)] is reg


def test_full_hybrid_handshake(hkey):
    c = coordinator(require_non_repudiation=True)
    eid = hkey.public.key_hash().hex()
    m = manifest(eid=eid)
    prov = c.provision(b.RegistrationRequest(m, hkey.public.to_bytes()), channel_mutually_authenticated=True)
    assert prov.key is None and prov.key_id == eid
    reg = c.complete(b.sign_manifest_hybrid(m, hkey))
    assert reg.method == "ed25519+ml-dsa-65" and reg.constraint.tier == "actuator"


def test_unauthenticated_channel_refused():
    c = coordinator()
    for flag in (False, None, 1, "yes"):
        with pytest.raises(NHEError, match="mutually authenticated"):
            c.provision(b.RegistrationRequest(manifest()), channel_mutually_authenticated=flag)


def test_key_returned_once():
    c = coordinator()
    c.provision(b.RegistrationRequest(manifest()), channel_mutually_authenticated=True)
    with pytest.raises(NHEError, match="once"):
        c.provision(b.RegistrationRequest(manifest()), channel_mutually_authenticated=True)


def test_unclassifiable_entity_gets_no_key():
    c = coordinator()
    with pytest.raises(NHEError, match="unclassifiable"):
        c.provision(b.RegistrationRequest(manifest(resources={})), channel_mutually_authenticated=True)
    assert eid_of(1) not in c.registry


def test_resigned_manifest_must_match_registered_one():
    c = coordinator()
    prov = c.provision(b.RegistrationRequest(manifest()), channel_mutually_authenticated=True)
    grown = manifest(resources={"cpu_cores": 64, "memory_mib": 16384, "gpu_count": 8})
    with pytest.raises(NHEError, match="differs"):
        c.complete(b.sign_manifest_mac(grown, prov.key))


def test_complete_without_provision_refused():
    c = coordinator()
    key = b.derive_entity_key(MASTER, eid_of(1))
    with pytest.raises(NHEError, match="pending"):
        c.complete(b.sign_manifest_mac(manifest(), key))


def test_bad_mac_at_step5_refused():
    c = coordinator()
    c.provision(b.RegistrationRequest(manifest()), channel_mutually_authenticated=True)
    with pytest.raises(NHEError):
        c.complete(b.sign_manifest_mac(manifest(), bytes(32)))
    assert eid_of(1) not in c.registry


def test_method_downgrade_refused(hkey):
    c = coordinator()
    eid = hkey.public.key_hash().hex()
    m = manifest(eid=eid)
    c.provision(b.RegistrationRequest(m, hkey.public.to_bytes()), channel_mutually_authenticated=True)
    # the derived key exists for this identifier, but a public key was registered
    with pytest.raises(NHEError, match="only its signature"):
        c.complete(b.sign_manifest_mac(m, b.derive_entity_key(MASTER, eid)))


def test_public_key_not_bound_to_identifier_refused(hkey):
    c = coordinator()
    with pytest.raises(NHEError, match="not bound"):
        c.provision(b.RegistrationRequest(manifest(), hkey.public.to_bytes()), channel_mutually_authenticated=True)


def test_non_repudiation_policy_refuses_mac():
    c = coordinator(require_non_repudiation=True)
    with pytest.raises(NHEError, match="non-repudiation"):
        c.provision(b.RegistrationRequest(manifest()), channel_mutually_authenticated=True)


def test_presigned_step2_manifest_must_verify(hkey):
    c = coordinator()
    eid = hkey.public.key_hash().hex()
    s = b.sign_manifest_hybrid(manifest(eid=eid), hkey)
    s["resources"]["cpu_cores"] = 99
    with pytest.raises(NHEError):
        c.provision(b.RegistrationRequest(s, hkey.public.to_bytes()), channel_mutually_authenticated=True)
    with pytest.raises(NHEError):
        c.provision(b.RegistrationRequest({**manifest(eid=eid_of(3)), "signature_method": "hmac-sha256",
                                           "signature": "00" * 32}), channel_mutually_authenticated=True)


# --------------------------------------------------------------------------- Section 7: gating

def registered():
    c = coordinator()
    mac_handshake(c, manifest())
    mac_handshake(c, manifest(eid=eid_of(2), actions=[{"class": "text", "physical": False}]))
    return c


def test_gate_permits_inside_both_envelopes():
    c = registered()
    c.gate(eid_of(1), b.Task(*ACTUATE, {"action:arm.move"}))
    c.gate(eid_of(2), b.Task(*CHAT, {"inference:llm.chat"}))


def test_actuator_task_never_dispatched_to_untiered_entity():
    """Section 1's motivating case."""
    c = registered()
    t = b.Task(*ACTUATE, {"action:arm.move"})
    with pytest.raises(NHEError, match="outside tier"):
        c.gate(eid_of(2), t)
    assert c.route(t, [eid_of(2), eid_of(1)]) == eid_of(1)            # rerouted
    with pytest.raises(NHEError, match="denied"):
        c.route(t, [eid_of(2)])


def test_gate_requires_declared_capability():
    c = registered()
    with pytest.raises(NHEError, match="not declared"):
        c.gate(eid_of(1), b.Task(*CHAT, {"inference:vision"}))


def test_gate_requires_active():
    c = registered()
    c.set_active(eid_of(1), False)
    with pytest.raises(NHEError, match="inactive"):
        c.gate(eid_of(1), b.Task(*CHAT))
    c.set_active(eid_of(1), True)
    c.gate(eid_of(1), b.Task(*CHAT))


def test_gate_fails_closed_on_anything_unevaluable():
    c = registered()
    assert not c.permits("unknown", b.Task(*CHAT))
    assert not c.permits(None, b.Task(*CHAT))
    assert not c.permits(eid_of(1), ("reason", "chat"))
    assert not c.permits(eid_of(1), b.Task("reason", "unlisted"))
    with pytest.raises(NHEError):
        b.Task("reason", "chat", "action:text")                       # a string is not a set
    with pytest.raises(NHEError):
        b.Task("reason", "chat", {"gpu"})
    with pytest.raises(NHEError):
        b.Task("", "chat")


# --------------------------------------------------------------------------- Section 7: assurance

def test_failed_assurance_demotes():
    c = registered()
    reg = c.record_assurance(eid_of(1), "action:arm.move", False)
    assert reg.constraint.tier == "reasoner" and reg.status == "active"
    assert not c.permits(eid_of(1), b.Task(*ACTUATE, {"action:arm.move"}))
    assert c.permits(eid_of(1), b.Task(*CHAT))


def test_failed_assurance_quarantines():
    c = registered()
    c.record_assurance(eid_of(1), "inference:llm.chat", False, on_fail="quarantine")
    assert not c.permits(eid_of(1), b.Task(*CHAT))
    with pytest.raises(NHEError):
        c.set_active(eid_of(1), True)


def test_demotion_to_nothing_quarantines():
    p = b.TierPolicy([b.Tier("only", {CHAT}, 10, required_capabilities={"inference:llm.chat"})])
    c = b.Coordinator(MASTER, p)
    mac_handshake(c, manifest())
    reg = c.record_assurance(eid_of(1), "inference:llm.chat", False)
    assert reg.status == "quarantined"


def test_assurance_result_must_be_boolean():
    c = registered()
    with pytest.raises(NHEError):
        c.record_assurance(eid_of(1), "action:arm.move", None)
    assert c.record_assurance(eid_of(1), "action:arm.move", True).constraint.tier == "actuator"
