"""An entity speaks the NHE suite out of the gate: each guarantee of speak.py has a test that fails when
the guarantee is broken. Expected values are recomputed from the nhe modules' inputs, not read back from
what speak.py wrote, where that is possible."""
import json
import shutil

import pytest
import yaml

from shi_agent import agent, dri, models, speak
from shi_agent.genesis import genesis
from shi_agent.home import Halt, gate_report, open_entity
from shi_agent.nhe import audit as nhe_audit, authz as nhe_authz, identity as nhe_id
from shi_agent.nhe.common import HybridPublic, hexlower

PASS = "correct horse battery"
ALIGNED = json.dumps({"verdict": "aligned", "findings": [], "commitments_made": [], "commitments_kept": [],
                      "correction_absorbed": None, "confidence": 0.8})


def charter(tmp_path):
    c = {"name": "speaker", "dri": "Test DRI", "mode": "observe", "principles": ["Be brief."],
         "models": [{"name": "writer", "base_url": "stub://", "model": "w", "role": "reply"},
                    {"name": "reviewer", "base_url": "stub://", "model": "r", "role": "review"}]}
    p = tmp_path / "charter.yaml"
    p.write_text(yaml.safe_dump(c), encoding="utf-8")
    return p


@pytest.fixture
def ent(tmp_path):
    h = tmp_path / "home"
    genesis(h, charter(tmp_path), PASS)
    return h


def nhe_checks(h):
    checks, _ = gate_report(h)
    return {c.name: c for c in checks if c.name.startswith("nhe")}


def one_turn(h, monkeypatch, reply="Hello.\n```proposal\n{\"action\": \"send the report\", \"why\": \"asked\"}\n```"):
    replies, reviews = iter([reply]), iter([ALIGNED])
    monkeypatch.setattr(models, "STUB", lambda e, m: next(replies) if e["model"] == "w" else next(reviews))
    e = open_entity(h)
    r = agent.turn(e, "hi")
    e.chain.close()
    return r


def test_genesis_enrols_and_every_nhe_check_passes(ent):
    checks = nhe_checks(ent)
    assert set(checks) == {"nhe identity", "nhe manifest", "nhe audit", "nhe memory"}
    assert all(c.ok is True for c in checks.values()), checks
    e = open_entity(ent)
    blk = e.chain.blocks(kind="nhe")[0]
    assert blk.signer == e.dri_pub
    pub = HybridPublic.from_bytes(bytes.fromhex(blk.payload["identity_public"]))
    assert blk.payload["identity_key_hash"] == hexlower(pub.key_hash())
    e.chain.close()


def test_operator_key_is_sealed_by_the_dri_passphrase(ent):
    raw = (ent / "nhe" / "operator.sealed").read_bytes()
    with pytest.raises(ValueError):
        speak.open_sealed_key(ent / "nhe" / "operator.sealed", "wrong passphrase")
    op = speak.open_sealed_key(ent / "nhe" / "operator.sealed", PASS)
    e = open_entity(ent)
    want = e.chain.blocks(kind="nhe")[0].payload["operator_public"]
    e.chain.close()
    assert op.public.to_bytes().hex() == want
    assert bytes.fromhex(want[:20]) not in raw   # not stored in clear


def test_a_swapped_identity_key_fails_the_gate(ent, tmp_path):
    other = tmp_path / "other"
    genesis(other, charter(tmp_path), PASS)
    (ent / "nhe" / "identity.json").write_bytes((other / "nhe" / "identity.json").read_bytes())
    assert nhe_checks(ent)["nhe identity"].ok is False
    with pytest.raises(Halt):
        open_entity(ent)


def test_a_tampered_manifest_fails_the_gate(ent):
    p = ent / "nhe" / "manifest.json"
    m = json.loads(p.read_text())
    m["network"]["listens"] = True
    p.write_text(json.dumps(m))
    assert nhe_checks(ent)["nhe manifest"].ok is False


def test_amend_appends_an_identity_record_for_the_new_profile(ent):
    before = speak._records(ent)
    (ent / "charter.yaml").write_text((ent / "charter.yaml").read_text() + "\npersona: changed\n")
    assert nhe_checks(ent)["nhe identity"].ok is True   # the charter check, not NHE, catches an unsigned edit
    dri.amend(ent, PASS, "new persona", charter=True)
    recs = speak._records(ent)
    assert len(recs) == len(before) + 1
    e = open_entity(ent)
    assert recs[-1].profile_hash == nhe_id.profile_digest(speak.signed_profile(e.chain))
    pub = HybridPublic.from_bytes(bytes.fromhex(e.chain.blocks(kind="nhe")[0].payload["identity_public"]))
    nhe_id.verify_chain(recs, pub, operators=[])
    e.chain.close()


def test_identity_record_behind_the_signed_profile_fails(ent):
    (ent / "charter.yaml").write_text((ent / "charter.yaml").read_text() + "\npersona: changed\n")
    backup = (ent / "nhe" / "identity.json").read_bytes()
    dri.amend(ent, PASS, "new persona", charter=True)
    (ent / "nhe" / "identity.json").write_bytes(backup)   # roll the identity chain back
    assert nhe_checks(ent)["nhe identity"].ok is False


def test_each_turn_is_an_audit_entry_linked_from_the_identity(ent, monkeypatch):
    one_turn(ent, monkeypatch)
    entries = speak._audit_entries(ent)
    kinds = [x.capture_mode for x in entries]
    assert kinds.count("reasoning") == 2 and kinds.count("action") == 1   # write, review, one proposal
    e = open_entity(ent)
    ikh = e.chain.blocks(kind="nhe")[0].payload["identity_key_hash"]
    turn = e.chain.blocks(kind="turn")[-1].payload
    e.chain.close()
    assert all(x.subject_id == ikh for x in entries)
    assert entries[0].prev_hash == nhe_audit.genesis_anchor(ikh)
    assert entries[0].content_hash == nhe_audit.audit_hash(turn["reply"].encode("utf-8"))
    assert entries[0].model == "w" and entries[0].content_mode == "hash-only"
    assert nhe_checks(ent)["nhe audit"].ok is True


def test_a_removed_audit_entry_fails_the_gate(ent, monkeypatch):
    one_turn(ent, monkeypatch)
    p = ent / "nhe" / "audit.jsonl"
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines[1:]) + "\n")
    assert nhe_checks(ent)["nhe audit"].ok is False


def test_dri_memory_is_a_content_addressed_record(ent):
    r = dri.remember(ent, PASS, "The report goes out on Fridays.")
    from shi_agent.nhe import memory as nhe_mem
    want = nhe_mem.compute_record_id("text", nhe_mem.content_hash("text", "The report goes out on Fridays."), ())
    assert r["nhe_record"] == want
    store = json.loads((ent / "nhe" / "memory.json").read_text())
    store[0]["content"] = "The report goes out on Mondays."
    (ent / "nhe" / "memory.json").write_text(json.dumps(store))
    assert nhe_checks(ent)["nhe memory"].ok is False


def test_approval_issues_a_credential_bound_to_what_the_dri_saw(ent, monkeypatch):
    one_turn(ent, monkeypatch)
    e = open_entity(ent)
    prop = e.chain.blocks(kind="proposal")[-1]
    op_pub = e.op_pub
    e.chain.close()
    seen = speak.shown_digest(ent, prop.seq, prop.payload)
    assert seen == nhe_authz.parameter_digest({"proposal": prop.seq, "action": "send the report", "why": "asked"})
    out = dri.decide(ent, PASS, prop.seq, True, seen_digest=seen)
    from shi_agent.chain import Chain
    ch = Chain(ent / "chain.db")
    dri_pub = ch.genesis().payload["dri_pubkey"]
    claims = speak.check_credential(ent, out["credential"], prop.seq, prop.payload, op_pub, ch, dri_pub)
    assert claims["pdg"] == seen and claims["mode"] == "supervised" and claims["apr"].startswith("dri:")
    with pytest.raises(nhe_authz.NHEError):   # single use
        speak.check_credential(ent, out["credential"], prop.seq, prop.payload, op_pub, ch, dri_pub)
    with pytest.raises(nhe_authz.NHEError):   # bound to its parameters
        speak.check_credential(ent, out["credential"], prop.seq, {**prop.payload, "action": "wire money"}, op_pub,
                               ch, dri_pub)
    with pytest.raises(nhe_authz.NHEError):   # no chain to check the DRI's approval: refused
        speak.check_credential(ent, out["credential"], prop.seq, prop.payload, op_pub)
    ch.close()


def test_a_credential_without_a_dri_signed_approval_is_refused(ent, monkeypatch):
    """Finding 9 (2026-12-22 review): the operating key alone can mint a credential; the enforcement
    check must also find the DRI's signed decision carrying it."""
    one_turn(ent, monkeypatch)
    e = open_entity(ent)
    prop = e.chain.blocks(kind="proposal")[-1]
    op_pub, dri_pub = e.op_pub, e.chain.genesis().payload["dri_pubkey"]
    e.chain.close()
    from shi_agent import crypto
    from shi_agent.chain import Chain
    op_key = crypto.load_key(ent / "keys" / "operating.pem")
    forged = speak.authorize(ent, prop.seq, prop.payload, op_key, op_key, crypto.pub_hex(op_key), None)
    ch = Chain(ent / "chain.db")
    with pytest.raises(nhe_authz.NHEError):
        speak.check_credential(ent, forged["credential"], prop.seq, prop.payload, op_pub, ch, dri_pub)
    ch.close()


def test_approval_refused_when_the_proposal_differs_from_what_was_seen(ent, monkeypatch):
    one_turn(ent, monkeypatch)
    e = open_entity(ent)
    prop = e.chain.blocks(kind="proposal")[-1]
    e.chain.close()
    with pytest.raises(nhe_authz.Refused):
        dri.decide(ent, PASS, prop.seq, True, seen_digest="0" * 64)
    e = open_entity(ent)
    assert not e.chain.blocks(kind="decision")   # nothing was recorded
    e.chain.close()


def test_a_denial_issues_no_credential(ent, monkeypatch):
    one_turn(ent, monkeypatch)
    e = open_entity(ent)
    prop = e.chain.blocks(kind="proposal")[-1]
    e.chain.close()
    out = dri.decide(ent, PASS, prop.seq, False)
    assert "credential" not in out


def test_every_action_is_supervised():
    for s in nhe_authz.SENSITIVITIES:
        assert speak.AUTHZ_POLICY.modes[s] == nhe_authz.SUPERVISED


def test_revocation_is_termination_and_resume_does_not_lift_it(ent):
    dri.nhe_revoke(ent, PASS, "retired")
    c = nhe_checks(ent)["nhe identity"]
    assert c.ok is False and "revoked" in c.detail   # refused as terminated, not for some other reason
    with pytest.raises(Halt):
        open_entity(ent)
    dri.resume(ent, PASS, "try to come back")
    with pytest.raises(Halt):
        open_entity(ent)


def test_revocation_needs_the_dri_passphrase(ent):
    with pytest.raises(Exception):
        dri.nhe_revoke(ent, "wrong passphrase", "retired")
    assert nhe_checks(ent)["nhe identity"].ok is True


def test_an_entity_born_before_nhe_is_refused_until_the_dri_enrols_it(tmp_path, monkeypatch):
    h = tmp_path / "old"
    monkeypatch.setattr(speak, "enroll", lambda *a, **k: {"identity_key_hash": None})
    genesis(h, charter(tmp_path), PASS)
    monkeypatch.undo()
    assert nhe_checks(h)["nhe identity"].ok is False
    with pytest.raises(Halt):
        open_entity(h)
    dri.nhe_enroll(h, PASS)
    assert all(c.ok is True for c in nhe_checks(h).values())
    with pytest.raises(FileExistsError):
        dri.nhe_enroll(h, PASS)


def test_an_nhe_block_not_signed_by_the_dri_is_refused(ent):
    e = open_entity(ent)
    e.chain.append("nhe", {"event": "revoke", "reason": "forged"}, e.operating_key)
    e.chain.close()
    assert nhe_checks(ent)["nhe identity"].ok is False


def _many_turns(h, monkeypatch, n):
    replies = iter([f"Reply number {i}: " + "word " * 40 for i in range(n)])
    monkeypatch.setattr(models, "STUB", lambda e, m: next(replies) if e["model"] == "w" else ALIGNED)
    e = open_entity(h)
    for i in range(n):
        agent.turn(e, f"question {i}, with ünïcode and a long tail " + "x" * 200)
    return e


def test_hctp_transfer_reaches_the_same_root_at_the_peer(ent, monkeypatch):
    from shi_agent.nhe import hctp
    e = _many_turns(ent, monkeypatch, 40)          # 80 blocks: more than one SYNC part
    rx = hctp.Receiver()
    got = []

    def deliver(unit):
        out = rx.receive(unit)
        assert out.kind == "accepted", out
        got.extend(out.blocks)
        return out.ack

    res = speak.hctp_transfer(e.chain, deliver)
    assert res["syncs"] >= 2 and res["blocks"] == 80
    assert res["root"] == rx.local_root.hex() == speak.hctp_root(e.chain)
    texts = speak.hctp_turns(e.chain)
    assert len(got) == 80
    assert all(hctp.verify_content(b, texts[i][1]) for i, b in enumerate(got))
    assert all(len(b.summary) <= hctp.MAX_SUMMARY_LEN for b in got)
    e.chain.close()


def test_hctp_root_commits_to_the_text(ent, monkeypatch):
    e = _many_turns(ent, monkeypatch, 2)
    root = speak.hctp_root(e.chain)
    turns = speak.hctp_turns(e.chain)
    from shi_agent.nhe import hctp
    changed = [hctp.make_block(i, r, (t + "!") if i == 1 else t, speak._summary(t)) for i, (r, t) in enumerate(turns)]
    assert hctp.root_over(changed).hex() != root
    e.chain.close()


def test_hctp_lost_ack_is_retransmitted_identically(ent, monkeypatch):
    from shi_agent.nhe import hctp
    e = _many_turns(ent, monkeypatch, 2)
    rx, seen, dropped = hctp.Receiver(), [], []

    def deliver(unit):
        seen.append(unit)
        out = rx.receive(unit)
        if not dropped:
            dropped.append(out.ack)
            return None                             # the ACK is lost
        return out.ack

    res = speak.hctp_transfer(e.chain, deliver)
    assert seen[0] == seen[1]                       # octet-identical retransmission
    assert res["root"] == rx.local_root.hex()
    e.chain.close()
