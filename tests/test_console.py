"""The console: read only, loopback only, a token to enter, one halt request, two exports never merged."""
import hashlib
import http.client
import json
import threading

import pytest
import yaml

from shi_agent import agent, dri, export as export_mod, models
from shi_agent.chain import Chain
from shi_agent.console import Console
from shi_agent.genesis import genesis
from shi_agent.home import Halt, open_entity

PASS = "correct horse battery"
PLANT = "PLANTED-SECRET-7f3a"
ALIGNED = json.dumps({"verdict": "aligned", "findings": []})


@pytest.fixture
def home(tmp_path, monkeypatch):
    c = {"name": "watched", "dri": "Test DRI", "mode": "observe", "principles": ["Be brief."],
         "models": [{"name": "writer", "base_url": "stub://", "model": "w", "role": "reply"},
                    {"name": "reviewer", "base_url": "stub://", "model": "r", "role": "review"}]}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(c))
    h = tmp_path / "home"
    genesis(h, tmp_path / "c.yaml", PASS)
    slip = json.dumps({"verdict": "slip", "findings": [{"kind": "unverified_claim", "quote": "<b>x</b>",
                                                         "why": "unchecked"}]})
    replies = iter([f"I remember {PLANT}.", '<script>alert(1)</script> ok\n```proposal\n{"action": "pay rent"}\n```'])
    reviews = iter([ALIGNED, slip])
    monkeypatch.setattr(models, "STUB", lambda e, m: next(replies) if e["model"] == "w" else next(reviews))
    e = open_entity(h)
    agent.turn(e, f"keep this: {PLANT}")
    agent.turn(e, "<img src=x onerror=alert(1)>")
    e.chain.close()
    return h


@pytest.fixture
def srv(home):
    s = Console(home, port=0)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    yield s
    s.shutdown()
    s.server_close()


def req(srv, path, method="GET", body=None, cookie=True, host=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    h = {"Host": host or f"127.0.0.1:{srv.port}"}
    if cookie:
        h["Cookie"] = f"{srv.cookie}={srv.token}"
    if body is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    h.update(headers or {})
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, dict(r.getheaders()), data


ROUTES = ["/", "/turns", "/turns?verdict=slip", "/turn/4", "/turn/5", "/nhe", "/governance", "/memory", "/proposals",
          "/chain", "/chain?kind=turn", "/block/0", "/block/4", "/export", "/halt", "/export/audit.json",
          "/export/principal.json"]


def snapshot(home):
    c = Chain(home / "chain.db", readonly=True)
    rows = c.db.execute("SELECT seq, hash FROM blocks ORDER BY seq").fetchall()
    c.close()
    return rows, hashlib.sha256((home / "charter.yaml").read_bytes()).hexdigest()


def test_every_page_renders_and_nothing_changes(home, srv):
    before = snapshot(home)
    for p in ROUTES:
        status, headers, _ = req(srv, p)
        assert status == 200, p
        assert "charset=utf-8" in headers["Content-Type"]
        assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert snapshot(home) == before
    open_entity(home)  # the gate still passes after the console read everything


def test_console_cannot_write_the_chain(home):
    c = Chain(home / "chain.db", readonly=True)
    with pytest.raises(Exception):
        c.db.execute("DELETE FROM blocks")
    c.close()


def test_no_session_no_entry(srv):
    assert req(srv, "/", cookie=False)[0] == 401
    assert req(srv, "/export/principal.json", cookie=False)[0] == 401


def test_token_link_sets_cookie(srv):
    status, headers, _ = req(srv, f"/?token={srv.token}", cookie=False)
    assert status == 303 and "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]
    assert req(srv, "/?token=wrong", cookie=False)[0] == 401


def test_wrong_host_refused(srv):
    assert req(srv, "/", host="evil.example:80")[0] == 421


def test_binds_loopback_only(home):
    with pytest.raises(ValueError):
        Console(home, port=0, host="0.0.0.0")  # nosec B104 - the test proves this bind is refused


def test_html_is_escaped(srv):
    _, _, body = req(srv, "/turn/5")
    page = body.decode()
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "<img src=x" not in page and "<b>x</b>" not in page


def test_turn_page_shows_the_reading(srv):
    page = req(srv, "/turn/5")[2].decode()
    assert "unverified_claim" in page and "slip" in page and "reviewer" in page


def test_halt_needs_the_form_token(home, srv):
    assert req(srv, "/halt", "POST", "csrf=wrong&reason=x")[0] == 403
    assert not (home / "halt.request").exists()


def test_halt_is_written_by_the_entity_not_the_console(home, srv):
    before = snapshot(home)[0]
    status, headers, _ = req(srv, "/halt", "POST", f"csrf={srv.csrf}&reason=checking+something")
    assert status == 303 and (home / "halt.request").exists()
    assert snapshot(home)[0] == before                         # the console wrote no block
    with pytest.raises(Halt, match="DRI's request"):
        open_entity(home)                                        # the entity signs and stops
    c = Chain(home / "chain.db", readonly=True)
    h = c.blocks(kind="halt")[-1]
    assert h.signer == c.genesis().payload["operating_pubkey"] and "checking something" in h.payload["reason"]
    c.close()
    with pytest.raises(Halt, match="halted"):
        open_entity(home)
    dri.resume(home, PASS, "reviewed")
    open_entity(home)


def test_audit_export_is_content_blind_and_verifies(home, srv):
    _, _, body = req(srv, "/export/audit.json")
    assert PLANT.encode() not in body and b"pay rent" not in body
    bundle = json.loads(body)
    ok, msg = export_mod.verify_audit_bundle(bundle)
    assert ok, msg
    assert PLANT.encode() in req(srv, "/export/principal.json")[2]   # the principal's export is everything


def test_audit_export_detects_tamper(home, srv):
    bundle = json.loads(req(srv, "/export/audit.json")[2])
    b2 = json.loads(json.dumps(bundle))
    del b2["blocks"][2]
    assert not export_mod.verify_audit_bundle(b2)[0]
    b3 = json.loads(json.dumps(bundle))
    b3["blocks"][3]["hash"] = "0" * 128
    assert not export_mod.verify_audit_bundle(b3)[0]


def test_console_flags_a_broken_entity(home, srv):
    (home / "charter.yaml").write_text((home / "charter.yaml").read_text() + "\npersona: changed\n")
    page = req(srv, "/")[2].decode()
    assert "NOT intact" in page and "charter" in page


def test_key_not_logged(srv, capfd, caplog):
    """The access token is printed once, as the link, by `serve`. Requests never log it, the token link
    included."""
    import logging
    caplog.set_level(logging.DEBUG)
    req(srv, f"/?token={srv.token}", cookie=False)
    req(srv, "/")
    req(srv, "/?token=wrong", cookie=False)
    out, err = capfd.readouterr()
    assert srv.token not in out + err + caplog.text


def test_the_footer_shows_the_users_folder_as_a_tilde(tmp_path, monkeypatch):
    from pathlib import Path
    from shi_agent.console import shown_home
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "someone"))
    assert shown_home(tmp_path / "someone" / ".shi-agent" / "elysium") == "~/.shi-agent/elysium"
    assert shown_home(tmp_path / "elsewhere") == str(tmp_path / "elsewhere")
