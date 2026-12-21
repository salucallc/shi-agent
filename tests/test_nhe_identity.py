# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shi_agent/nhe/identity.py against draft-ruvalcaba-nhe-identity-00.

Expected values are never typed in: they are extracted from the draft text in specs/, or recomputed
here with hashlib and json directly, without calling the function under test."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from shi_agent.nhe.common import HybridKey, NHEError
from shi_agent.nhe import identity as idn
from shi_agent.nhe.identity import (
    CapabilityAttestation,
    IdentityRecord,
    IdentityRevoked,
    ProfileCommitment,
    ProofOfControlVerifier,
    ProofResponse,
    append,
    find_forks,
    genesis,
    inspect_chain,
    profile_digest,
    prove_control,
    revocation_marker,
    revoke,
    verify_capability,
    verify_chain,
)

SPEC = (Path(__file__).resolve().parent.parent / "specs" / "draft-ruvalcaba-nhe-identity-00.txt").read_text(encoding="utf-8")


def ts(i: int) -> str:
    return f"2026-12-21T10:00:{i:02d}.000000Z"


def h(b: bytes) -> bytes:
    return hashlib.sha3_256(b).digest()


def prof(n: int) -> bytes:
    return h(f"profile-{n}".encode())


@pytest.fixture(scope="module")
def key():
    return HybridKey.generate()


@pytest.fixture(scope="module")
def other():
    return HybridKey.generate()


@pytest.fixture(scope="module")
def operator():
    return HybridKey.generate()


@pytest.fixture(scope="module")
def chain(key):
    g = genesis(key, prof(0), timestamp=ts(0))
    r1 = append(key, g, prof(1), timestamp=ts(1))
    r2 = append(key, r1, prof(2), timestamp=ts(2))
    return [g, r1, r2]


def independent_canonical(r: IdentityRecord) -> bytes:
    """Section 4.1 recomputed by hand: fixed member order, lowercase hex, no whitespace. The nested
    signature object is in RFC 8785 order, which for these ASCII member names is sort_keys."""
    sig = json.dumps(r.signature, sort_keys=True, separators=(",", ":"))
    return ('{"identity_key_hash":"%s","profile_hash":"%s","prior_record_hash":"%s","timestamp":"%s","signature":%s}'
            % (r.identity_key_hash.hex(), r.profile_hash.hex(), r.prior_record_hash.hex(), r.timestamp, sig)).encode()


# --------------------------------------------------------------------------- facts extracted from the draft

def test_record_member_order_comes_from_the_draft():
    block = re.search(r"record = \{(.*?)\}", SPEC, re.S).group(1)
    names = tuple(re.findall(r"^\s*(\w+)\s*:", block, re.M))
    assert names == idn.RECORD_FIELDS
    assert idn.SIGNED_FIELDS == names[:4]


def test_genesis_sentinel_comes_from_the_draft():
    m = re.search(r"sentinel of (\d+) zero\s+octets \(0x(\d\d) repeated (\d+) times\)", SPEC)
    n, octet, n2 = int(m.group(1)), int(m.group(2), 16), int(m.group(3))
    assert n == n2
    assert idn.GENESIS_SENTINEL == bytes([octet]) * n


def test_linkage_hash_named_by_the_draft_is_sha3_256(chain):
    assert "SHA3-256 digest of the canonical\n   serialization of its immediate predecessor" in SPEC
    for prev, cur in zip(chain, chain[1:]):
        assert cur.prior_record_hash == hashlib.sha3_256(independent_canonical(prev)).digest()


# --------------------------------------------------------------------------- 4.1 canonical form

def test_canonical_form_matches_independent_recomputation(chain):
    for r in chain:
        assert r.canonical() == independent_canonical(r)
        assert r.record_hash() == h(independent_canonical(r))


def test_signing_input_is_the_first_four_members(key, chain):
    r = chain[1]
    expected = ('{"identity_key_hash":"%s","profile_hash":"%s","prior_record_hash":"%s","timestamp":"%s"}'
                % (r.identity_key_hash.hex(), r.profile_hash.hex(), r.prior_record_hash.hex(), r.timestamp)).encode()
    assert r.signing_input() == expected
    assert key.public.verify(r.signature, expected)


def test_identity_key_hash_is_sha3_of_public_key(key, chain):
    assert chain[0].identity_key_hash == hashlib.sha3_256(key.public.to_bytes()).digest()


def test_canonical_round_trip_and_refusals(chain):
    r = chain[1]
    assert IdentityRecord.from_canonical(r.canonical()) == r
    d = json.loads(r.canonical())
    spaced = json.dumps(d, indent=1).encode()
    with pytest.raises(NHEError):
        IdentityRecord.from_canonical(spaced)
    reordered = json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(NHEError):
        IdentityRecord.from_canonical(reordered)
    extra = dict(d, note="x")
    with pytest.raises(NHEError):
        IdentityRecord.from_dict(extra)
    upper = dict(d, profile_hash=d["profile_hash"].upper())
    with pytest.raises(NHEError):
        IdentityRecord.from_dict(upper)
    dup = r.canonical().replace(b'"timestamp"', b'"timestamp":"x","timestamp"', 1)
    with pytest.raises(NHEError):
        IdentityRecord.from_canonical(dup)


def test_timestamp_needs_sub_second_precision(key):
    with pytest.raises(NHEError):
        genesis(key, prof(0), timestamp="2026-12-21T10:00:00Z")


def test_unknown_suite_is_refused(chain):
    d = json.loads(chain[0].canonical())
    d["signature"]["suite"] = "ed25519"
    with pytest.raises(NHEError, match="not implemented"):
        IdentityRecord.from_dict(d)


# --------------------------------------------------------------------------- 4.2 / 4.3 verification

def test_chain_verifies(key, chain):
    v = verify_chain(chain, key.public, operators=())
    assert v.length == 3 and not v.revoked
    assert v.head == chain[2] and v.current == chain[2]
    assert v.head_hash == h(independent_canonical(chain[2]))
    assert chain[0].is_genesis and chain[0].prior_record_hash == bytes(32)


def test_empty_chain_refused(key):
    with pytest.raises(NHEError):
        verify_chain([], key.public, operators=())


def test_tampered_profile_breaks_signature(key, chain):
    bad = IdentityRecord(chain[1].identity_key_hash, prof(99), chain[1].prior_record_hash,
                         chain[1].timestamp, chain[1].signature)
    with pytest.raises(NHEError, match="signature"):
        verify_chain([chain[0], bad], key.public, operators=())


def test_each_signature_half_is_required(key, chain):
    for half in ("ed25519", "ml-dsa-65"):
        sig = dict(chain[0].signature)
        sig[half] = ("00" if sig[half][:2] != "00" else "11") + sig[half][2:]
        bad = IdentityRecord(chain[0].identity_key_hash, chain[0].profile_hash, chain[0].prior_record_hash,
                             chain[0].timestamp, sig)
        with pytest.raises(NHEError, match="signature"):
            verify_chain([bad], key.public, operators=())


def test_broken_linkage_refused_even_when_signed(key, chain):
    # A correctly signed record that links to genesis, placed after record 1.
    stray = append(key, chain[0], prof(7), timestamp=ts(3))
    with pytest.raises(NHEError, match="prior_record_hash"):
        verify_chain([chain[0], chain[1], stray], key.public, operators=())


def test_genesis_must_come_first(key, chain):
    with pytest.raises(NHEError):
        verify_chain(chain[1:], key.public, operators=())
    g2 = genesis(key, prof(5), timestamp=ts(4))
    with pytest.raises(NHEError):
        verify_chain([chain[0], g2], key.public, operators=())


def test_wrong_public_key_refused(other, chain):
    with pytest.raises(NHEError, match="identity_key_hash"):
        verify_chain(chain, other.public, operators=())


def test_signature_by_another_key_refused(key, other, chain):
    forged = idn._new_record(other, chain[0].identity_key_hash, prof(3), chain[0].record_hash(), ts(5))
    with pytest.raises(NHEError, match="signature"):
        verify_chain([chain[0], forged], key.public, operators=())


def test_timestamps_must_not_go_backwards(key, chain):
    with pytest.raises(NHEError):
        append(key, chain[2], prof(3), timestamp=ts(1))
    back = idn._new_record(key, chain[0].identity_key_hash, prof(3), chain[2].record_hash(), ts(1))
    with pytest.raises(NHEError, match="timestamp"):
        verify_chain(chain + [back], key.public, operators=())


def test_checkpoint(key, chain):
    v = verify_chain(chain[2:], key.public, operators=(), checkpoint=h(independent_canonical(chain[1])))
    assert v.head == chain[2]
    with pytest.raises(NHEError):
        verify_chain(chain[2:], key.public, operators=(), checkpoint=h(independent_canonical(chain[0])))
    with pytest.raises(NHEError):
        verify_chain(chain, key.public, operators=(), checkpoint=bytes(32))


def test_no_fork(key, chain):
    fork_a = append(key, chain[1], prof(10), timestamp=ts(6))
    fork_b = append(key, chain[1], prof(11), timestamp=ts(6))
    a = chain[:2] + [fork_a]
    b = chain[:2] + [fork_b]
    # Each branch alone is well formed.
    verify_chain(a, key.public, operators=())
    verify_chain(b, key.public, operators=())
    # Once the verifier knows of the other branch, it MUST refuse (sections 4.2, 4.3 (c), 11).
    with pytest.raises(NHEError, match="fork"):
        verify_chain(a, key.public, operators=(), observed=[fork_b])
    forks = find_forks(a + b)
    assert len(forks) == 1 and {forks[0][0].profile_hash, forks[0][1].profile_hash} == {prof(10), prof(11)}
    # The same record seen twice is not a fork.
    assert find_forks(chain + chain) == []


def test_observed_records_of_other_identities_ignored(key, other, chain):
    og = genesis(other, prof(0), timestamp=ts(0))
    verify_chain(chain, key.public, operators=(), observed=[og])


def test_stale_chain_refused(key, chain):
    with pytest.raises(NHEError, match="not current"):
        verify_chain(chain[:2], key.public, operators=(), observed=[chain[2]])


# --------------------------------------------------------------------------- 9 revocation

def test_revocation_marker_recomputed_independently(key, operator):
    ikh = key.public.key_hash()
    stmt = json.dumps({"identity_key_hash": ikh.hex(),
                       "operator_key_hash": hashlib.sha3_256(operator.public.to_bytes()).hexdigest(),
                       "scope": "identity", "type": "draft-ruvalcaba-nhe-identity-00/revocation"},
                      sort_keys=True, separators=(",", ":")).encode()
    assert revocation_marker(ikh, operator.public, "identity") == h(stmt)
    with pytest.raises(NHEError):
        revocation_marker(ikh, operator.public, "everything")


@pytest.mark.parametrize("scope", ["identity", "key"])
def test_revocation_is_terminal_and_invalidates(key, operator, chain, scope):
    rv = revoke(operator, chain[2], scope=scope, timestamp=ts(7))
    revoked = chain + [rv]
    with pytest.raises(IdentityRevoked):
        verify_chain(revoked, key.public, operators=[operator.public])
    view = inspect_chain(revoked, key.public, operators=[operator.public])
    assert view.revoked and view.revocation_scope == scope
    assert view.revoked_by == operator.public.key_hash()
    assert view.current == chain[2] and view.head == rv
    # Nothing may follow a revocation record.
    after = append(key, rv, prof(8), timestamp=ts(8))
    with pytest.raises(NHEError, match="terminal"):
        inspect_chain(revoked + [after], key.public, operators=[operator.public])


def test_revocation_by_unknown_operator_refused(key, operator, chain):
    rv = revoke(operator, chain[2], scope="identity", timestamp=ts(7))
    # A verifier that does not honour this operator cannot tell what the record is: refusal.
    with pytest.raises(NHEError):
        verify_chain(chain + [rv], key.public, operators=())


def test_revocation_marker_signed_by_entity_refused(key, operator, chain):
    marker = revocation_marker(chain[0].identity_key_hash, operator.public, "identity")
    fake = append(key, chain[2], marker, timestamp=ts(7))
    with pytest.raises(NHEError, match="operator"):
        verify_chain(chain + [fake], key.public, operators=[operator.public])


def test_withheld_revocation_found_in_observed(key, operator, chain):
    rv = revoke(operator, chain[2], scope="identity", timestamp=ts(7))
    with pytest.raises(IdentityRevoked):
        verify_chain(chain, key.public, operators=[operator.public], observed=[rv])


# --------------------------------------------------------------------------- 5 proof of control

def test_proof_of_control(key, chain):
    v = ProofOfControlVerifier(next_counter=1)
    c = v.issue()
    assert len(c.nonce) == 32
    resp = prove_control(key, c, chain[-1])
    assert resp.prior_record_hash == chain[-1].prior_record_hash
    view = v.verify(resp, chain, key.public, operators=(), high_value=False, revocation_status_known=False)
    assert view.head == chain[-1]
    # Replay of an accepted response.
    with pytest.raises(NHEError):
        v.verify(resp, chain, key.public, operators=(), high_value=False, revocation_status_known=False)


def test_proof_signing_input_recomputed(key, chain):
    v = ProofOfControlVerifier(next_counter=5)
    c = v.issue()
    resp = prove_control(key, c, chain[-1])
    msg = json.dumps({"counter": 5, "identity_key_hash": key.public.key_hash().hex(), "nonce": c.nonce.hex(),
                      "prior_record_hash": chain[-1].prior_record_hash.hex(),
                      "purpose": "draft-ruvalcaba-nhe-identity-00/proof-of-control"},
                     sort_keys=True, separators=(",", ":")).encode()
    assert key.public.verify(resp.signature, msg)
    assert ProofResponse.from_dict(json.loads(json.dumps(resp.to_dict()))) == resp


def test_nonces_are_distinct_and_counters_increase():
    v = ProofOfControlVerifier(next_counter=0)
    cs = [v.issue() for _ in range(16)]
    assert len({c.nonce for c in cs}) == 16
    assert [c.counter for c in cs] == list(range(16))


def test_counter_monotonic(key, chain):
    v = ProofOfControlVerifier(next_counter=1)
    c1, c2 = v.issue(), v.issue()
    v.verify(prove_control(key, c2, chain[-1]), chain, key.public, operators=(), high_value=False,
             revocation_status_known=False)
    with pytest.raises(NHEError, match="freshness"):
        v.verify(prove_control(key, c1, chain[-1]), chain, key.public, operators=(), high_value=False,
                 revocation_status_known=False)


def test_unissued_counter_and_wrong_nonce_refused(key, chain):
    v = ProofOfControlVerifier(next_counter=1)
    c = v.issue()
    forged = idn.Challenge(c.nonce, c.counter + 5)
    with pytest.raises(NHEError, match="not issued"):
        v.verify(prove_control(key, forged, chain[-1]), chain, key.public, operators=(), high_value=False,
                 revocation_status_known=False)
    c = v.issue()
    wrong = idn.Challenge(bytes(32), c.counter)
    with pytest.raises(NHEError, match="nonce"):
        v.verify(prove_control(key, wrong, chain[-1]), chain, key.public, operators=(), high_value=False,
                 revocation_status_known=False)


def test_proof_by_another_key_refused(key, other, chain):
    v = ProofOfControlVerifier(next_counter=1)
    c = v.issue()
    sig = other.sign(idn.proof_signing_input(key.public.key_hash(), c.nonce, c.counter, chain[-1].prior_record_hash))
    resp = ProofResponse(key.public.key_hash(), c.nonce, c.counter, chain[-1].prior_record_hash, sig)
    with pytest.raises(NHEError, match="signature"):
        v.verify(resp, chain, key.public, operators=(), high_value=False, revocation_status_known=False)


def test_proof_bound_to_current_record(key, chain):
    v = ProofOfControlVerifier(next_counter=1)
    c = v.issue()
    old = prove_control(key, c, chain[1])
    with pytest.raises(NHEError, match="current record"):
        v.verify(old, chain, key.public, operators=(), high_value=False, revocation_status_known=False)


def test_proof_on_revoked_identity_refused(key, operator, chain):
    rv = revoke(operator, chain[2], scope="identity", timestamp=ts(7))
    v = ProofOfControlVerifier(next_counter=1)
    c = v.issue()
    resp = prove_control(key, c, chain[2])
    with pytest.raises(IdentityRevoked):
        v.verify(resp, chain + [rv], key.public, operators=[operator.public], high_value=False,
                 revocation_status_known=True)


def test_high_value_needs_revocation_status(key, chain):
    v = ProofOfControlVerifier(next_counter=1)
    c = v.issue()
    with pytest.raises(NHEError, match="revocation status"):
        v.verify(prove_control(key, c, chain[-1]), chain, key.public, operators=(), high_value=True,
                 revocation_status_known=False)
    c = v.issue()
    v.verify(prove_control(key, c, chain[-1]), chain, key.public, operators=(), high_value=True,
             revocation_status_known=True)


# --------------------------------------------------------------------------- 6 capability attestation

def _ind_mth(leaves):
    """RFC 9162 section 2.1.1, written out here independently with hashlib."""
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha3_256(b"\x01" + _ind_mth(leaves[:k]) + _ind_mth(leaves[k:])).digest()


def _ind_leaf(obj):
    return hashlib.sha3_256(b"\x00" + json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).digest()


def test_profile_commitment_root_recomputed():
    profile = {"capabilities": ["mesh.send", "memory.read", "tool.shell"], "model": "m", "limits": {"rpm": 10}}
    pc = ProfileCommitment.create(profile)
    leaves = [_ind_leaf({"kind": "capability", "name": c, "salt": pc.salts["capability:" + c].hex()})
              for c in profile["capabilities"]]
    leaves.append(_ind_leaf({"kind": "remainder", "profile": {"model": "m", "limits": {"rpm": 10}},
                             "salt": pc.salts["remainder"].hex()}))
    assert pc.profile_hash == _ind_mth(sorted(leaves))


@pytest.mark.parametrize("n", range(0, 9))
def test_every_capability_attests_for_every_tree_size(key, n):
    profile = {"capabilities": [f"cap{i}" for i in range(n)], "x": 1}
    pc = ProfileCommitment.create(profile)
    g = genesis(key, pc.profile_hash, timestamp=ts(0))
    for c in profile["capabilities"]:
        att = pc.attest(c)
        assert att.tree_size == n + 1
        verify_capability(att, [g], key.public, operators=())
        again = CapabilityAttestation.from_dict(json.loads(json.dumps(att.to_dict())))
        verify_capability(again, [g], key.public, operators=())


def test_capability_attestation_refusals(key, operator):
    profile = {"capabilities": ["a", "b", "c", "secret-thing"], "owner": "ops"}
    pc = ProfileCommitment.create(profile)
    g = genesis(key, pc.profile_hash, timestamp=ts(0))
    att = pc.attest("a")
    blob = json.dumps(att.to_dict())
    assert "secret-thing" not in blob and "ops" not in blob
    with pytest.raises(NHEError):
        pc.attest("z")
    renamed = CapabilityAttestation(att.profile_hash, "b", att.salt, att.leaf_index, att.tree_size, att.path)
    with pytest.raises(NHEError, match="inclusion"):
        verify_capability(renamed, [g], key.public, operators=())
    bent = CapabilityAttestation(att.profile_hash, "a", att.salt, att.leaf_index, att.tree_size,
                                 (h(b"x"),) + att.path[1:])
    with pytest.raises(NHEError, match="inclusion"):
        verify_capability(bent, [g], key.public, operators=())
    moved = CapabilityAttestation(att.profile_hash, "a", att.salt, (att.leaf_index + 1) % att.tree_size,
                                  att.tree_size, att.path)
    with pytest.raises(NHEError, match="inclusion"):
        verify_capability(moved, [g], key.public, operators=())
    # After a configuration change, the old profile no longer attests.
    pc2 = ProfileCommitment.create({"capabilities": ["b"], "owner": "ops"})
    r1 = append(key, g, pc2.profile_hash, timestamp=ts(1))
    with pytest.raises(NHEError, match="current profile"):
        verify_capability(att, [g, r1], key.public, operators=())
    # A revoked identity attests nothing.
    rv = revoke(operator, g, scope="identity", timestamp=ts(2))
    with pytest.raises(IdentityRevoked):
        verify_capability(att, [g, rv], key.public, operators=[operator.public])


def test_profile_shape_refusals():
    with pytest.raises(NHEError):
        ProfileCommitment.create({"capabilities": ["a", "a"]})
    with pytest.raises(NHEError):
        ProfileCommitment.create({"capabilities": "a"})
    with pytest.raises(NHEError):
        ProfileCommitment({"capabilities": ["a"]}, {"remainder": bytes(32)})


def test_plain_profile_digest_recomputed():
    p = {"b": 1, "a": "x"}
    assert profile_digest(p) == h(b'{"a":"x","b":1}')
    with pytest.raises(NHEError):
        profile_digest({"f": 1.5})
