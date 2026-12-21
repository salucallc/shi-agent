# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shi_agent.nhe.mesh, draft-ruvalcaba-nhe-mesh-00 (revision -00).

Expected hashes and signing inputs are recomputed here with hashlib, json and cryptography directly,
never by calling the function under test."""
from __future__ import annotations

import copy
import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from shi_agent.nhe.common import HybridKey, NHEError
from shi_agent.nhe import mesh as M

T0 = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def advance(self, s):
        self.t += timedelta(seconds=s)


def allow_all(actor, op, task_id):
    return True


@pytest.fixture(scope="module")
def keys():
    return [HybridKey.generate() for _ in range(4)]


@pytest.fixture(params=["memory", "directory"])
def transport(request, tmp_path):
    return M.MemoryTransport() if request.param == "memory" else M.DirectoryTransport(tmp_path / "mesh")


def make_mesh(keys, transport, n=3, authorize=allow_all, clock=None):
    clock = clock or Clock()
    return [M.Participant(k, transport, M.PeerKeys(k.public for k in keys), authorize,
                          presence_window_s=30, clock=clock) for k in keys[:n]], clock


def indep_canon(obj) -> bytes:
    # Independent canonical form for these ASCII-keyed, float-free objects.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


# --------------------------------------------------------------------------- names and envelope

def test_name_is_sha3_of_public_key_wire_form(keys):
    pub = keys[0].public
    wire = b"ed25519+ml-dsa-65\x00" + pub.ed25519 + pub.mldsa65
    assert M.name_of(pub) == hashlib.sha3_256(wire).hexdigest()


def test_envelope_signature_covers_canonical_form_with_context(keys):
    env = M.make_envelope(keys[0], "SEND", {"payload": "00ff"}, recipient=M.name_of(keys[1].public))
    unsigned = {k: v for k, v in env.items() if k != "sig"}
    msg = b"nhe-mesh-00\x00" + indep_canon(unsigned)
    Ed25519PublicKey.from_public_bytes(keys[0].public.ed25519).verify(bytes.fromhex(env["sig"]["ed25519"]), msg)
    peers = M.PeerKeys([keys[0].public])
    assert M.verify_envelope(env, peers) is env


def test_op_hash_is_sha3_of_whole_signed_envelope(keys):
    env = M.make_envelope(keys[0], "HEARTBEAT", {"seq": 1})
    assert M.op_hash(env) == hashlib.sha3_256(indep_canon(env)).hexdigest()


@pytest.mark.parametrize("mutate", [
    lambda e: e["body"].__setitem__("payload", "01"),
    lambda e: e.__setitem__("created_at", "2026-01-01T00:00:00.000000Z"),
    lambda e: e["sig"].__setitem__("ed25519", "00" * 64),
    lambda e: e["sig"].__setitem__("ml-dsa-65", e["sig"]["ml-dsa-65"][:-2] + ("00" if e["sig"]["ml-dsa-65"][-2:] != "00" else "01")),
    lambda e: e["sig"].pop("ml-dsa-65"),
    lambda e: e.__setitem__("extra", 1),
    lambda e: e.pop("id"),
    lambda e: e.__setitem__("type", "PING"),
    lambda e: e.__setitem__("protocol", "nhe-mesh-01"),
])
def test_tampered_envelope_refused(keys, mutate):
    env = M.make_envelope(keys[0], "SEND", {"payload": "00"}, recipient=M.name_of(keys[1].public))
    peers = M.PeerKeys([keys[0].public, keys[1].public])
    bad = copy.deepcopy(env)
    mutate(bad)
    with pytest.raises(NHEError):
        M.verify_envelope(bad, peers)


def test_claimed_sender_must_match_signer(keys):
    # Section 4.1: authentication MUST bind to the claimed sender. C signs but names A as sender.
    a, c = keys[0], keys[2]
    env = M.make_envelope(c, "SEND", {"payload": "00"}, recipient=M.name_of(keys[1].public))
    env["sender"] = M.name_of(a.public)
    env["sig"] = c.sign(M.signing_input(env))
    with pytest.raises(NHEError, match="does not verify"):
        M.verify_envelope(env, M.PeerKeys(k.public for k in keys))


def test_unknown_sender_refused(keys):
    env = M.make_envelope(keys[3], "HEARTBEAT", {"seq": 1})
    with pytest.raises(NHEError, match="unknown"):
        M.verify_envelope(env, M.PeerKeys([keys[0].public]))


@pytest.mark.parametrize("mtype,body,recipient", [
    ("HEARTBEAT", {"seq": -1}, None),
    ("HEARTBEAT", {"seq": True}, None),
    ("HEARTBEAT", {"seq": 1}, "aa" * 32),
    ("SEND", {"payload": "00"}, None),
    ("SEND", {"payload": "ZZ"}, "aa" * 32),
    ("SEND", {"payload": "00", "x": 1}, "aa" * 32),
    ("CREATE", {"task_id": "11" * 16, "version": 1, "prior": "00" * 32, "scope": {"any": True},
                "descriptor": "", "claim_ttl_s": None}, None),
    ("CREATE", {"task_id": "11" * 16, "version": 0, "prior": "00" * 32, "scope": {"peers": []},
                "descriptor": "", "claim_ttl_s": None}, None),
    ("CREATE", {"task_id": "11" * 16, "version": 0, "prior": "00" * 32, "scope": {"any": True},
                "descriptor": "", "claim_ttl_s": 0}, None),
    ("CLAIM", {"task_id": "11" * 16, "version": 0, "prior": "00" * 32}, None),
])
def test_malformed_bodies_refused(keys, mtype, body, recipient):
    with pytest.raises(NHEError):
        M.make_envelope(keys[0], mtype, body, recipient=recipient)


def test_float_refused(keys):
    with pytest.raises(NHEError):
        M.make_envelope(keys[0], "HEARTBEAT", {"seq": 1.0})
    with pytest.raises(NHEError):
        M.strict_json('{"a": 1.5}')


def test_strict_json_refuses_duplicate_members():
    with pytest.raises(NHEError, match="duplicate"):
        M.strict_json('{"a": 1, "a": 2}')


def test_participant_requires_a_grant_check(keys):
    with pytest.raises(NHEError):
        M.Participant(keys[0], M.MemoryTransport(), M.PeerKeys(), None, presence_window_s=10)


# --------------------------------------------------------------------------- messaging (4.1)

def test_send_receive_ack(keys, transport):
    (a, b, c), _ = make_mesh(keys, transport)
    mid = a.send(b.name, b"hello")
    got = b.receive()
    assert [(m.id, m.sender, m.payload) for m in got] == [(mid, a.name, b"hello")]
    assert c.receive() == []
    assert b.receive()[0].id == mid          # still there until acknowledged
    b.ack(mid)
    assert b.receive() == []


def test_replayed_message_refused_after_ack(keys, transport):
    (a, b, _), _ = make_mesh(keys, transport)
    a.send(b.name, b"x")
    m = b.receive()[0]
    b.ack(m.id)
    transport.deliver(b.name, m.envelope)        # an attacker re-injects it
    assert b.receive() == []
    assert any("replay" in r for _, r in b.rejected)


def test_forged_and_misaddressed_messages_rejected_and_removed(keys, transport):
    (a, b, c), _ = make_mesh(keys, transport)
    forged = M.make_envelope(keys[2], "SEND", {"payload": "00"}, recipient=b.name)
    forged["sender"] = a.name                    # claims to be A, signed by C
    transport.deliver(b.name, forged)
    misaddressed = M.make_envelope(keys[0], "SEND", {"payload": "00"}, recipient=c.name)
    transport.deliver(b.name, misaddressed)
    assert b.receive() == []
    assert len(b.rejected) == 2
    assert transport.fetch(b.name) == []


def test_directory_transport_rejects_corrupt_inbox_file(keys, tmp_path):
    t = M.DirectoryTransport(tmp_path / "mesh")
    (a, b, _), _ = make_mesh(keys, t)
    a.send(b.name, b"ok")
    (tmp_path / "mesh" / "inbox" / b.name / ("ab" * 16 + ".json")).write_text("{not json", encoding="utf-8")
    got = b.receive()
    assert [m.payload for m in got] == [b"ok"]
    assert len(b.rejected) == 1 and len(t.fetch(b.name)) == 1


def test_directory_transport_refuses_path_like_names(tmp_path):
    t = M.DirectoryTransport(tmp_path / "mesh")
    with pytest.raises(NHEError):
        t.fetch("../../etc")
    with pytest.raises(NHEError):
        t.read_ops("..")


# --------------------------------------------------------------------------- presence (4.1)

def test_heartbeat_liveness(keys, transport):
    (a, b, _), clock = make_mesh(keys, transport)
    a.heartbeat()
    seen = b.observe_presence()
    assert seen[a.name].seq == 1 and b.alive(a.name)
    b.observe_presence()                         # re-reading the same announcement is fine
    assert b.rejected == []
    clock.advance(31)
    assert not b.alive(a.name)
    a.heartbeat()
    assert b.observe_presence()[a.name].seq == 2 and b.alive(a.name)


def test_heartbeat_sequence_must_increase(keys):
    peers = M.PeerKeys([keys[0].public])
    table = M.PresenceTable(peers, 30)
    t = T0.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    table.observe(M.make_envelope(keys[0], "HEARTBEAT", {"seq": 5}, created_at=t), T0)
    with pytest.raises(NHEError, match="does not increase"):
        table.observe(M.make_envelope(keys[0], "HEARTBEAT", {"seq": 5}, created_at=t), T0)
    with pytest.raises(NHEError, match="does not increase"):
        table.observe(M.make_envelope(keys[0], "HEARTBEAT", {"seq": 4}, created_at=t), T0)


def test_future_heartbeat_refused(keys):
    table = M.PresenceTable(M.PeerKeys([keys[0].public]), 30, max_skew_s=5)
    t = (T0 + timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with pytest.raises(NHEError, match="future"):
        table.observe(M.make_envelope(keys[0], "HEARTBEAT", {"seq": 1}, created_at=t), T0)


# --------------------------------------------------------------------------- tasks (4.2)

def test_task_lifecycle(keys, transport):
    (a, b, c), _ = make_mesh(keys, transport)
    t = a.create_task(b"do x", scope={"any": True}, claim_ttl_s=60)
    assert t.state == M.OPEN and t.descriptor == b"do x" and t.creator == a.name
    assert [v.task_id for v in c.open_tasks()] == [t.task_id]
    won = b.claim(t.task_id)
    assert won.won and won.task.state == M.CLAIMED and won.task.claimant == b.name
    lost = c.claim(t.task_id)
    assert not lost.won and lost.task.state == M.CLAIMED and lost.task.claimant == b.name
    assert c.open_tasks() == []
    with pytest.raises(NHEError):
        c.complete(t.task_id, b"stolen")
    done = b.complete(t.task_id, b"result")
    assert done.state == M.COMPLETED and done.result == b"result" and done.version == 2
    with pytest.raises(NHEError):
        b.complete(t.task_id, b"again")
    assert not c.claim(t.task_id).won


def test_chain_linkage_recomputed_independently(keys, transport):
    (a, b, _), _ = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    b.claim(t.task_id)
    b.complete(t.task_id, b"r")
    ops = transport.read_ops(t.task_id)
    assert ops[0]["body"]["prior"] == "00" * 32
    for i in (1, 2):
        assert ops[i]["body"]["version"] == i
        assert ops[i]["body"]["prior"] == hashlib.sha3_256(indep_canon(ops[i - 1])).hexdigest()


def test_duplicate_task_id_refused(keys, transport):
    (a, b, _), _ = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    with pytest.raises(NHEError, match="already exists"):
        b.create_task(b"e", scope={"any": True}, claim_ttl_s=None, task_id=t.task_id)


def test_concurrent_claims_exactly_one_wins(keys, transport):
    many = [HybridKey.generate() for _ in range(8)]
    allkeys = [keys[0]] + many
    parts, _ = make_mesh(allkeys, transport, n=len(allkeys))
    t = parts[0].create_task(b"d", scope={"any": True}, claim_ttl_s=60)
    barrier = threading.Barrier(len(many))
    results = []

    def go(p):
        barrier.wait()
        results.append((p.name, p.claim(t.task_id)))

    threads = [threading.Thread(target=go, args=(p,)) for p in parts[1:]]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    winners = [n for n, r in results if r.won]
    assert len(winners) == 1
    assert all(r.task.claimant == winners[0] for _, r in results)
    assert len(transport.read_ops(t.task_id)) == 2


def test_claim_is_retry_safe(keys, transport):
    (a, b, c), _ = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    assert b.claim(t.task_id).won
    assert b.claim(t.task_id).won                # the response was lost; asking again is safe
    op = transport.read_ops(t.task_id)[1]
    assert transport.append_op(t.task_id, 1, op) is True      # identical re-submission
    other = M.make_envelope(keys[2], "CLAIM", {"task_id": t.task_id, "version": 1,
                                                "prior": op["body"]["prior"]})
    assert transport.append_op(t.task_id, 1, other) is False
    assert len(transport.read_ops(t.task_id)) == 2


def test_claim_deadline_reopens_task(keys, transport):
    (a, b, c), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=10)
    assert b.claim(t.task_id).won
    clock.advance(10)
    assert a.task(t.task_id).state == M.CLAIMED          # deadline is inclusive
    clock.advance(1)
    v = a.task(t.task_id)
    assert v.state == M.OPEN and v.expired and v.claimant is None
    assert [x.task_id for x in a.open_tasks()] == [t.task_id]
    with pytest.raises(NHEError):
        b.complete(t.task_id, b"late")                   # the stale claimant cannot finish
    assert c.claim(t.task_id).won
    assert c.complete(t.task_id, b"r").state == M.COMPLETED


def test_complete_within_deadline_and_no_ttl_never_expires(keys, transport):
    (a, b, _), clock = make_mesh(keys, transport)
    t1 = a.create_task(b"d", scope={"any": True}, claim_ttl_s=10)
    t2 = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    b.claim(t1.task_id)
    b.claim(t2.task_id)
    clock.advance(5)
    assert b.complete(t1.task_id, b"ok").state == M.COMPLETED
    clock.advance(10**6)
    assert a.task(t2.task_id).state == M.CLAIMED


def _forge_append(transport, key, mtype, task_id, version, prior, created_at, extra=None):
    body = {"task_id": task_id, "version": version, "prior": prior, **(extra or {})}
    env = M.make_envelope(key, mtype, body, created_at=created_at)
    assert transport.append_op(task_id, version, env)
    return env


def test_replayed_complete_and_claim_detected(keys, transport):
    (a, b, c), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=10)
    b.claim(t.task_id)
    old_claim = transport.read_ops(t.task_id)[1]
    clock.advance(20)
    c.claim(t.task_id)
    # The transport is untrusted: it accepts a replayed CLAIM at the next slot, readers refuse it.
    assert transport.append_op(t.task_id, 3, old_claim)
    with pytest.raises(NHEError, match="version"):
        a.task(t.task_id)


def test_replayed_complete_cannot_overwrite_later_state(keys, transport):
    (a, b, c), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    b.claim(t.task_id)
    b.complete(t.task_id, b"r")
    ops = transport.read_ops(t.task_id)
    # Re-number the old COMPLETE for the next slot: its signature then fails.
    bad = copy.deepcopy(ops[2])
    bad["body"]["version"] = 3
    assert transport.append_op(t.task_id, 3, bad)
    with pytest.raises(NHEError):
        a.task(t.task_id)


def test_prior_must_link(keys, transport):
    (a, b, _), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    _forge_append(transport, keys[1], "CLAIM", t.task_id, 1, "ab" * 32, clock())
    with pytest.raises(NHEError, match="prior"):
        a.task(t.task_id)


def test_complete_by_non_claimant_refused_by_readers(keys, transport):
    (a, b, c), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    b.claim(t.task_id)
    head = a.task(t.task_id).head
    _forge_append(transport, keys[2], "COMPLETE", t.task_id, 2, head, clock(), {"result": "00"})
    with pytest.raises(NHEError, match="current claimant"):
        a.task(t.task_id)
    assert a.open_tasks() == [] and a.rejected


def test_backdated_and_future_operations_refused(keys, transport):
    (a, b, _), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    head = a.task(t.task_id).head
    earlier = (clock.t - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _forge_append(transport, keys[1], "CLAIM", t.task_id, 1, head, earlier)
    with pytest.raises(NHEError, match="dated before"):
        a.task(t.task_id)

    t2 = a.create_task(b"d", scope={"any": True}, claim_ttl_s=10)
    head = a.task(t2.task_id).head
    later = (clock.t + timedelta(seconds=3600)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _forge_append(transport, keys[1], "CLAIM", t2.task_id, 1, head, later)   # would stretch the deadline
    with pytest.raises(NHEError, match="future"):
        a.task(t2.task_id)


def test_scope_limits_claimants(keys, transport):
    (a, b, c), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"peers": sorted([b.name])}, claim_ttl_s=None)
    assert c.open_tasks(claimable=True) == []
    with pytest.raises(NHEError, match="scope"):
        c.claim(t.task_id)
    _forge_append(transport, keys[2], "CLAIM", t.task_id, 1, t.head, clock())
    with pytest.raises(NHEError, match="scope"):
        a.task(t.task_id)


def test_unsorted_scope_refused(keys, transport):
    (a, b, c), _ = make_mesh(keys, transport)
    names = sorted([b.name, c.name], reverse=True)
    with pytest.raises(NHEError, match="sorted"):
        a.create_task(b"d", scope={"peers": names}, claim_ttl_s=None)


def test_authority_is_checked_not_granted(keys, transport):
    def no_claims_for_c(actor, op, task_id):
        return not (op == "CLAIM" and actor == M.name_of(keys[2].public))

    (a, b, c), clock = make_mesh(keys, transport, authorize=no_claims_for_c)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    with pytest.raises(NHEError, match="grant"):
        c.claim(t.task_id)
    _forge_append(transport, keys[2], "CLAIM", t.task_id, 1, t.head, clock())
    with pytest.raises(NHEError, match="grant"):
        a.task(t.task_id)


def test_grant_answer_must_be_exactly_true(keys, transport):
    (a, _, _), _ = make_mesh(keys, transport, authorize=lambda *_: "yes")
    with pytest.raises(NHEError, match="grant"):
        a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)


def test_task_chain_must_start_with_create(keys, transport):
    (a, b, _), clock = make_mesh(keys, transport)
    claim = M.make_envelope(keys[1], "CLAIM", {"task_id": "22" * 16, "version": 1, "prior": "00" * 32},
                            created_at=clock())
    with pytest.raises(NHEError):
        M.replay_task([claim], a.peers, allow_all, clock.t)
    with pytest.raises(NHEError):
        M.replay_task([], a.peers, allow_all, clock.t)


def test_two_processes_style_directory_sharing(keys, tmp_path):
    # Two independent transport objects over one directory behave as one mesh.
    t1, t2 = M.DirectoryTransport(tmp_path / "m"), M.DirectoryTransport(tmp_path / "m")
    clock = Clock()
    allpub = [k.public for k in keys]
    a = M.Participant(keys[0], t1, M.PeerKeys(allpub), allow_all, presence_window_s=30, clock=clock)
    b = M.Participant(keys[1], t2, M.PeerKeys(allpub), allow_all, presence_window_s=30, clock=clock)
    a.send(b.name, b"over the directory")
    assert b.receive()[0].payload == b"over the directory"
    task = a.create_task(b"d", scope={"any": True}, claim_ttl_s=None)
    assert b.claim(task.task_id).won
    assert a.task(task.task_id).claimant == b.name


def test_late_complete_refused_by_readers(keys, transport):
    # A stale claimant writes COMPLETE straight to the store after its deadline; readers refuse it.
    (a, b, _), clock = make_mesh(keys, transport)
    t = a.create_task(b"d", scope={"any": True}, claim_ttl_s=10)
    b.claim(t.task_id)
    head = transport.read_ops(t.task_id)
    head = hashlib.sha3_256(indep_canon(head[-1])).hexdigest()
    clock.advance(11)
    _forge_append(transport, keys[1], "COMPLETE", t.task_id, 2, head, clock(), {"result": "00"})
    with pytest.raises(NHEError, match="deadline"):
        a.task(t.task_id)
