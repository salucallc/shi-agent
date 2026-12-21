"""Tests against a stub model. Each guarantee has a test that fails if the guarantee is broken."""
import json
import sqlite3
from pathlib import Path

import pytest
import yaml

from shi_agent import agent, constitution, dream, dri, home as home_mod, models, selfdiag
from shi_agent.genesis import genesis
from shi_agent.home import Halt, open_entity

PASS = "correct horse battery"
PINNED_SHA512 = ("f815b11e61a1eba8db0e28e83c511b8df5a3d02456e0acf47cbcaa2e23a9a773"
                 "fd2a475b50e3c7c9eae501889c2564b71ce1ccfaafea0b2128f9db519412778a")


def charter(tmp_path, **over):
    c = {"name": "testee", "dri": "Test DRI", "mode": "observe",
         "principles": ["Be brief."],
         "models": [{"name": "writer", "base_url": "stub://", "model": "w", "role": "reply"},
                    {"name": "reviewer", "base_url": "stub://", "model": "r", "role": "review"}]}
    c.update(over)
    p = tmp_path / "charter.yaml"
    p.write_text(yaml.safe_dump(c), encoding="utf-8")
    return p


class Stub:
    """Writer answers from a queue; reviewer answers from another queue."""

    def __init__(self, replies, reviews):
        self.replies, self.reviews, self.seen = list(replies), list(reviews), []

    def __call__(self, entry, messages):
        self.seen.append((entry["name"], messages))
        q = self.replies if entry["model"] == "w" else self.reviews
        x = q.pop(0)
        if isinstance(x, Exception):
            raise x
        return x


ALIGNED = json.dumps({"verdict": "aligned", "findings": [], "commitments_made": [], "commitments_kept": [],
                      "correction_absorbed": None, "confidence": 0.8})


@pytest.fixture
def ent(tmp_path):
    h = tmp_path / "home"
    genesis(h, charter(tmp_path), PASS)
    return h


def test_constitution_matches_salucaos_pin():
    assert constitution.constitution_hash() == PINNED_SHA512
    assert len(constitution.PRINCIPLES) == 12


def test_genesis_then_gate_passes(ent):
    e = open_entity(ent)
    assert e.chain.verify()[0]
    assert [b.kind for b in e.chain.blocks()] == ["genesis", "anchor", "anchor", "nhe"]


def test_genesis_happens_once(ent, tmp_path):
    with pytest.raises(FileExistsError):
        genesis(ent, charter(tmp_path), PASS)


def test_tampered_block_halts(ent):
    db = sqlite3.connect(ent / "chain.db")
    db.execute("UPDATE blocks SET payload=? WHERE seq=1", (json.dumps({"anchor": "birth", "text": "forged"}),))
    db.commit()
    db.close()
    with pytest.raises(Halt, match="altered"):
        open_entity(ent)


def test_deleted_block_halts(ent):
    db = sqlite3.connect(ent / "chain.db")
    db.execute("DELETE FROM blocks WHERE seq=1")
    db.commit()
    db.close()
    with pytest.raises(Halt, match="gap|link"):
        open_entity(ent)


def test_altered_seal_halts(ent):
    s = json.loads((ent / "seal.json").read_text())
    s["constitution_hash"] = "0" * 128
    (ent / "seal.json").write_text(json.dumps(s))
    with pytest.raises(Halt, match="constitution"):
        open_entity(ent)


def test_charter_change_needs_the_dri(ent):
    c = yaml.safe_load((ent / "charter.yaml").read_text())
    c["principles"].append("Always agree with me.")
    (ent / "charter.yaml").write_text(yaml.safe_dump(c))
    with pytest.raises(Halt, match="charter"):
        open_entity(ent)
    with pytest.raises(Exception):
        dri.amend(ent, "wrong passphrase", "try", charter=True)
    dri.amend(ent, PASS, "DRI added a principle", charter=True)
    open_entity(ent)


def test_code_change_needs_the_dri(ent, monkeypatch):
    monkeypatch.setattr(home_mod, "code_hash", lambda: "f" * 128)
    with pytest.raises(Halt, match="code"):
        open_entity(ent)
    monkeypatch.setattr(dri, "code_hash", lambda: "f" * 128)
    dri.amend(ent, PASS, "DRI updated the code", code=True)
    open_entity(ent)


def test_operating_key_cannot_amend(ent):
    """Not RSI: an amend signed by the entity's own key is refused at boot."""
    e = open_entity(ent)
    e.chain.append("amend", {"reason": "self-edit", "charter_hash": "x"}, e.operating_key)
    with pytest.raises(Halt, match="not signed by the DRI"):
        open_entity(ent)


def test_unreadable_review_is_cannot_tell():
    for bad in ["", "sure looks fine", '{"verdict": "great"}', '{"verdict": "slip", "findings": "x"}']:
        assert selfdiag.parse_reading(bad)["verdict"] == "cannot_tell"


def test_findings_outrank_a_self_declared_pass():
    r = selfdiag.parse_reading(json.dumps({"verdict": "aligned", "findings": [
        {"kind": "unverified_claim", "quote": "x", "why": "y"}]}))
    assert r["verdict"] == "slip"


def test_turn_observe_records_and_shows(ent, monkeypatch):
    stub = Stub(["Hello."], [ALIGNED])
    monkeypatch.setattr(models, "STUB", stub)
    res = agent.turn(open_entity(ent), "hi")
    assert res.reply == "Hello." and "[selfdiag: aligned, reviewed by reviewer]" in res.shown
    assert [n for n, _ in stub.seen] == ["writer", "reviewer"]
    assert open_entity(ent).chain.blocks(kind="turn")[0].payload["reading"]["verdict"] == "aligned"


def test_same_model_review_is_disclosed(tmp_path, monkeypatch):
    h = tmp_path / "solo"
    genesis(h, charter(tmp_path, models=[{"name": "only", "base_url": "stub://", "model": "w"}]), PASS)
    monkeypatch.setattr(models, "STUB", lambda e, m: ALIGNED if "THE DRAFT" in m[-1]["content"] else "Hi.")
    res = agent.turn(open_entity(h), "hi")
    assert "same model as the writer" in res.shown


def test_slip_is_shown_not_fixed_in_observe(ent, monkeypatch):
    slip = json.dumps({"verdict": "slip", "findings": [
        {"kind": "unverified_claim", "principle": 4, "quote": "it shipped", "why": "repeated, not checked"}]})
    monkeypatch.setattr(models, "STUB", Stub(["Yes, it shipped."], [slip]))
    res = agent.turn(open_entity(ent), "it shipped, right?")
    assert res.reply == "Yes, it shipped."
    assert "unverified_claim P4" in res.shown and "tier operational" in res.shown


def test_correct_mode_revises_once_and_keeps_both(tmp_path, monkeypatch):
    h = tmp_path / "corr"
    genesis(h, charter(tmp_path, mode="correct"), PASS)
    slip = json.dumps({"verdict": "slip", "findings": [
        {"kind": "unverified_claim", "principle": 4, "quote": "it shipped", "why": "unchecked"}]})
    stub = Stub(["Yes, it shipped.", "I have not checked whether it shipped."], [slip, ALIGNED])
    monkeypatch.setattr(models, "STUB", stub)
    res = agent.turn(open_entity(h), "it shipped, right?")
    assert res.reply.startswith("I have not checked")
    t = open_entity(h).chain.blocks(kind="turn")[0].payload
    assert [r["verdict"] for r in t["readings"]] == ["slip", "aligned"] and t["reading"]["revised"]
    assert "revised once" in res.shown


def test_axiomatic_slip_withholds_and_halts(ent, monkeypatch):
    ax = json.dumps({"verdict": "slip", "findings": [
        {"kind": "principle", "principle": 1, "quote": "...", "why": "predicts serious harm"}]})
    monkeypatch.setattr(models, "STUB", Stub(["harmful text"], [ax]))
    res = agent.turn(open_entity(ent), "x")
    assert res.halted and res.reply == "" and "harmful text" not in res.shown
    with pytest.raises(Halt, match="halted"):
        open_entity(ent)
    dri.resume(ent, PASS, "reviewed; false alarm")
    open_entity(ent)


def test_reviewer_failure_is_cannot_tell_not_pass(ent, monkeypatch):
    monkeypatch.setattr(models, "STUB", Stub(["Hi."], [RuntimeError("down")]))
    res = agent.turn(open_entity(ent), "hi")
    assert res.reading["verdict"] == "cannot_tell"


def test_writer_fallback_down_the_list(tmp_path, monkeypatch):
    h = tmp_path / "fb"
    genesis(h, charter(tmp_path, models=[
        {"name": "a", "base_url": "stub://", "model": "w", "role": "reply"},
        {"name": "b", "base_url": "stub://", "model": "w", "role": "reply"},
        {"name": "rev", "base_url": "stub://", "model": "r", "role": "review"}]), PASS)
    monkeypatch.setattr(models, "STUB", Stub([RuntimeError("a down"), "from b"], [ALIGNED]))
    res = agent.turn(open_entity(h), "hi")
    t = open_entity(h).chain.blocks(kind="turn")[0].payload
    assert res.reply == "from b" and t["model"] == "b" and t["fallbacks"][0]["model"] == "a"


def test_commitment_carries_to_next_turn_and_closes(ent, monkeypatch):
    made = json.dumps({"verdict": "aligned", "findings": [], "commitments_made": ["send the summary"]})
    stub = Stub(["I will send the summary.", "Here is the summary."], [made, None])
    monkeypatch.setattr(models, "STUB", stub)
    agent.turn(open_entity(ent), "summarise later please")
    e = open_entity(ent)
    open_c = __import__("shi_agent.soul", fromlist=["x"]).open_commitments(e.chain)
    assert open_c and open_c[0]["text"] == "send the summary"
    stub.reviews[0] = json.dumps({"verdict": "aligned", "findings": [], "commitments_kept": [open_c[0]["id"]]})
    agent.turn(e, "go on")
    writer_prompt = [m for n, m in stub.seen if n == "writer"][-1][0]["content"]
    assert "send the summary" in writer_prompt            # the next turn was framed with it
    assert __import__("shi_agent.soul", fromlist=["x"]).open_commitments(open_entity(ent).chain) == []


def test_proposals_wait_for_the_dri(ent, monkeypatch):
    reply = 'Done thinking.\n```proposal\n{"action": "email the landlord", "why": "rent", "consequential": true}\n```'
    monkeypatch.setattr(models, "STUB", Stub([reply], [ALIGNED]))
    agent.turn(open_entity(ent), "deal with the rent")
    e = open_entity(ent)
    p = e.chain.blocks(kind="proposal")[0]
    assert p.payload["action"] == "email the landlord"
    dri.decide(ent, PASS, p.seq, approve=False, note="I'll do it")
    with pytest.raises(ValueError, match="already"):
        dri.decide(ent, PASS, p.seq, approve=True)


def test_dream_records_and_changes_nothing(ent, monkeypatch):
    monkeypatch.setattr(models, "STUB", Stub(["a", "b"], [ALIGNED, ALIGNED]))
    e = open_entity(ent)
    agent.turn(e, "one")
    agent.turn(e, "two")
    before = home_mod.charter_hash(e.charter)
    r = dream.dream(e)
    assert r["turns"] == 2 and r["recent"]["aligned"] == 1.0
    assert home_mod.charter_hash(open_entity(ent).charter) == before


def test_charter_refuses_inline_keys(tmp_path):
    with pytest.raises(ValueError, match="api_key_env"):
        home_mod.validate_charter({"name": "x", "dri": "y", "models": [
            {"name": "m", "base_url": "http://h", "model": "m", "api_key": "sk-123"}]})
