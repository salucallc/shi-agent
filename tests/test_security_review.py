"""Regression tests for the 2026-12-22 security review of the public repo, one or more per finding.
Each test reproduces the problem the review described and expects it refused. Which of them fail on
the code before the fix is recorded in the pull request, from an actual run, not asserted here."""
import json
import os
import sqlite3

import pytest
import yaml

from shi_agent import agent, cli, crypto, dri, export, models, soul
from shi_agent.chain import Chain
from shi_agent.console import Console, body_length
from shi_agent.genesis import genesis
from shi_agent.home import gate_report, open_entity

PASS = "correct horse battery"
ALIGNED = json.dumps({"verdict": "aligned", "findings": [], "commitments_made": [], "commitments_kept": [],
                      "correction_absorbed": None, "confidence": 0.8})


def charter(tmp_path):
    c = {"name": "elysium", "dri": "Test DRI", "mode": "observe", "principles": ["Be brief."],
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


def turn(h, monkeypatch, text="hi", via=None,
         reply="Hello.\n```proposal\n{\"action\": \"send the report\", \"why\": \"asked\"}\n```"):
    replies, reviews = iter([reply]), iter([ALIGNED])
    monkeypatch.setattr(models, "STUB", lambda e, m: next(replies) if e["model"] == "w" else next(reviews))
    e = open_entity(h)
    r = agent.turn(e, text, via=via) if via else agent.turn(e, text)
    e.chain.close()
    return r


def chain_check(h):
    checks, _ = gate_report(h)
    return next(c for c in checks if c.name == "chain")


def op_key(h):
    return crypto.load_key(h / "keys" / "operating.pem")


# ---------------------------------------------------------------- finding 1: who may sign what

@pytest.mark.parametrize("kind,payload", [
    ("resume", {"reason": "signed by the operating key"}),
    ("decision", {"proposal": 1, "approved": True, "note": ""}),
    ("memory", {"text": "planted", "source": "dri", "trust": "dri"}),
    ("amend", {"reason": "signed by the operating key"}),
    ("anchor", {"anchor": "late", "text": "planted", "source": "x", "trust": "dri"}),
])
def test_dri_only_blocks_signed_by_the_operating_key_break_the_chain(ent, kind, payload):
    ch = Chain(ent / "chain.db")
    ch.append(kind, payload, op_key(ent))
    ch.close()
    c = chain_check(ent)
    assert c.ok is False and "not signed by the DRI" in c.detail, c.detail


def test_an_operating_key_resume_does_not_lift_a_halt(ent):
    ch = Chain(ent / "chain.db")
    ch.append("halt", {"reason": "axiomatic"}, op_key(ent))
    ch.append("resume", {"reason": "operating key"}, op_key(ent))
    ch.close()
    with pytest.raises(Exception):
        open_entity(ent)


def test_the_dri_may_still_sign_every_kind(ent):
    dri.resume(ent, PASS, "after review")
    dri.remember(ent, PASS, "The report goes out on Fridays.")
    assert chain_check(ent).ok is True


# ---------------------------------------------------------------- finding 2: truncation

def test_deleting_the_newest_blocks_is_detected(ent, monkeypatch):
    turn(ent, monkeypatch)
    ch = Chain(ent / "chain.db")
    last = ch.head().seq
    ch.close()
    db = sqlite3.connect(ent / "chain.db")
    db.execute("DELETE FROM blocks WHERE seq >= ?", (last - 1,))
    db.commit()
    db.close()
    c = chain_check(ent)
    assert c.ok is False and "blocks were removed" in c.detail, c.detail


def test_deleting_the_head_anchor_is_detected(ent):
    (ent / "chain.head").unlink()
    c = chain_check(ent)
    assert c.ok is False and "anchor" in c.detail


def test_a_head_the_dri_kept_must_still_be_in_the_chain(ent):
    ch = Chain(ent / "chain.db")
    kept = ch.head().hash
    assert ch.verify(head=kept)[0] is True
    assert ch.verify(head="0" * 128)[0] is False
    ch.close()


# ---------------------------------------------------------------- finding 3: export binds kind and time

def bundle(h):
    ch = Chain(h / "chain.db")
    b = export.audit_bundle(ch, json.loads((h / "seal.json").read_text()))
    ch.close()
    return json.loads(json.dumps(b))


def test_audit_export_verifies(ent, monkeypatch):
    turn(ent, monkeypatch)
    ok, msg = export.verify_audit_bundle(bundle(ent))
    assert ok, msg
    assert "kind, time" in msg


@pytest.mark.parametrize("field,value", [("kind", "turn"), ("ts", 1.0)])
def test_relabelling_or_backdating_an_exported_block_is_detected(ent, monkeypatch, field, value):
    turn(ent, monkeypatch)
    b = bundle(ent)
    b["blocks"][-1][field] = value
    ok, msg = export.verify_audit_bundle(b)
    assert ok is False and "does not match its hash" in msg, msg


def test_a_cut_short_export_is_detected(ent, monkeypatch):
    turn(ent, monkeypatch)
    b = bundle(ent)
    b["blocks"] = b["blocks"][:-2]
    ok, msg = export.verify_audit_bundle(b)
    assert ok is False and "head anchor" in msg, msg


def test_the_export_stays_content_blind(ent, monkeypatch):
    turn(ent, monkeypatch, text="my plan involves pineapples")
    assert "pineapples" not in json.dumps(bundle(ent))


# ---------------------------------------------------------------- finding 4: harness text is not the DRI

def test_text_from_a_harness_is_never_recalled_as_the_dri(ent, monkeypatch):
    turn(ent, monkeypatch, text="tell me about the zebra principles", via={"harness": "claude-code"})
    ch = Chain(ent / "chain.db")
    hits = soul.recall(ch, "zebra principles")
    hist = soul.history(ch)
    ch.close()
    mine = [x for x in hits if "zebra" in x["text"] and x["text"].startswith("Harness")]
    assert mine and all(x["trust"] == "unverified" for x in mine)
    assert not any(x["text"].startswith("DRI said") and "zebra" in x["text"] for x in hits)
    assert hist[0]["content"].startswith("[sent through the harness claude-code")


# ---------------------------------------------------------------- finding 5: key wrapping and minimum

def test_a_new_dri_key_uses_the_strong_wrapping(ent):
    pem = (ent / "keys" / "dri.pem").read_bytes()
    assert b"BEGIN OPENSSH PRIVATE KEY" in pem and not crypto.weakly_wrapped(ent / "keys" / "dri.pem")


def test_an_old_weakly_wrapped_key_still_opens_and_can_be_rewrapped(ent):
    from cryptography.hazmat.primitives import serialization as s
    path = ent / "keys" / "dri.pem"
    key = crypto.load_key(path, PASS)
    path.write_bytes(key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                       s.BestAvailableEncryption(PASS.encode())))
    assert crypto.weakly_wrapped(path)
    out = dri.rewrap_key(ent, PASS)
    assert out["rewrapped"] is True and not crypto.weakly_wrapped(path)
    assert crypto.pub_hex(crypto.load_key(path, PASS)) == crypto.pub_hex(key)
    old = [p for p in (ent / "keys").iterdir() if "TO-DELETE" in p.name]
    assert len(old) == 1 and crypto.pub_hex(crypto.load_key(old[0], PASS)) == crypto.pub_hex(key)


def test_a_short_passphrase_is_refused_at_genesis(tmp_path):
    with pytest.raises(ValueError, match="at least 12"):
        genesis(tmp_path / "h", charter(tmp_path), "elevenchars")


# ---------------------------------------------------------------- finding 6: passphrase variable

def test_a_passphrase_variable_that_was_not_asked_for_is_refused(ent, monkeypatch):
    monkeypatch.setenv("SHI_AGENT_DRI_PASSPHRASE", PASS)
    with pytest.raises(SystemExit) as e:
        cli.main(["--home", str(ent), "resume", "--reason", "x"])
    assert "--passphrase-from-env" in str(e.value)


def test_the_passphrase_variable_works_when_asked_for(ent, monkeypatch, capsys):
    monkeypatch.setenv("SHI_AGENT_DRI_PASSPHRASE", PASS)
    cli.main(["--home", str(ent), "--passphrase-from-env", "resume", "--reason", "x"])
    assert '"seq"' in capsys.readouterr().out


# ---------------------------------------------------------------- finding 7: where a key may be sent

@pytest.mark.parametrize("entry,why", [
    ({"name": "m", "base_url": "https://models.example/v1", "model": "x", "api_key_env": "SHI_AGENT_DRI_PASSPHRASE"},
     "another credential"),
    ({"name": "m", "base_url": "https://models.example/v1", "model": "x", "api_key_env": "AWS_SECRET_ACCESS_KEY"},
     "another credential"),
    ({"name": "m", "base_url": "https://models.example/v1", "model": "x", "api_key_env": "GITHUB_TOKEN"},
     "another credential"),
    ({"name": "m", "base_url": "http://models.example/v1", "model": "x", "api_key_env": "OPENROUTER_API_KEY"},
     "only sent over https"),
    ({"name": "m", "base_url": "https://user:pw@models.example/v1", "model": "x"}, "no user name"),
    ({"name": "m", "base_url": "file:///etc/passwd", "model": "x"}, "http:// or https://"),
])
def test_unsafe_model_endpoints_are_refused_before_any_call(entry, why, monkeypatch):
    monkeypatch.setattr(models.httpx, "post", lambda *a, **k: pytest.fail("a request was sent"))
    assert why in (models.endpoint_problem(entry) or "")
    with pytest.raises(ValueError, match=why):
        models._call(entry, [{"role": "user", "content": "hi"}], 5.0)


@pytest.mark.parametrize("entry", [
    {"name": "m", "base_url": "https://openrouter.ai/api/v1", "model": "x", "api_key_env": "OPENROUTER_API_KEY"},
    {"name": "m", "base_url": "http://127.0.0.1:11434/v1", "model": "x", "api_key_env": "OLLAMA_API_KEY"},
    {"name": "m", "base_url": "http://192.168.1.20:11434/v1", "model": "x"},
])
def test_ordinary_model_endpoints_are_allowed(entry):
    assert models.endpoint_problem(entry) is None


# ---------------------------------------------------------------- finding 8: cookies and form tokens

def test_each_server_has_its_own_cookie_and_a_form_token_that_is_not_the_session(ent):
    a, b = Console(ent, port=0), Console(ent, port=0)
    try:
        assert a.cookie != b.cookie and a.cookie.endswith(str(a.port))
        assert a.csrf != a.token and a.token not in a.csrf
    finally:
        a.server_close()
        b.server_close()


# ---------------------------------------------------------------- finding 10: proposal fields

def test_a_model_cannot_repoint_or_pad_a_proposal(ent, monkeypatch):
    reply = 'Ok.\n```proposal\n{"action": "a", "why": "b", "turn": 1, "approved": true, "extra": "x"}\n```'
    r = turn(ent, monkeypatch, reply=reply)
    ch = Chain(ent / "chain.db")
    p = ch.blocks(kind="proposal")[-1]
    ch.close()
    assert p.payload == {"action": "a", "why": "b", "turn": r.seq}


# ---------------------------------------------------------------- finding 11: owner-only home

def test_the_home_is_made_owner_only_on_posix(ent, monkeypatch):
    """Runs on every OS: the POSIX branch is driven with a stand-in `os`, and the call is recorded."""
    import types
    from shi_agent import home as home_mod
    calls = []
    fake = types.SimpleNamespace(name="posix", chmod=lambda p, m: calls.append((str(p), m)))
    monkeypatch.setattr(home_mod, "os", fake)
    home_mod.private_dir(ent)
    assert calls == [(str(ent), 0o700)]
    fake.name = "nt"
    home_mod.private_dir(ent)
    assert len(calls) == 1


# ---------------------------------------------------------------- finding 13: body length

@pytest.mark.parametrize("value,want", [("-1", None), ("abc", None), ("", 0), ("99999999", 4096), ("10", 10)])
def test_bad_content_lengths_are_refused(value, want):
    assert body_length({"Content-Length": value}, 4096) == want
