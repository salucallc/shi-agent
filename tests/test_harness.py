import io
import json
import sqlite3

import pytest

from shi_agent import cli, harness, mcpserver, models
from shi_agent.chain import Chain
from shi_agent.home import open_entity

from test_shi_agent import ALIGNED, PASS, Stub, ent  # noqa: F401 - ent is a fixture


def rpc(server, *msgs):
    inp = io.BytesIO(b"".join((json.dumps(m) + "\n").encode() for m in msgs))
    out = io.BytesIO()
    server.run(inp, out)
    return [json.loads(x) for x in out.getvalue().decode().splitlines()]


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "claude-code", "version": "9"},
                   "capabilities": {}}}
INITED = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def call(i, name, **args):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


def text(resp):
    return resp["result"]["content"][0]["text"]


def blocks(home, kind):
    ch = Chain(home / "chain.db", readonly=True)
    try:
        return ch.blocks(kind=kind)
    finally:
        ch.close()


def test_handshake_lists_tools_and_offers_no_dri_act(ent):
    r = rpc(mcpserver.Server(ent), INIT, INITED, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(r) == 2, "a notification gets no answer"
    assert r[0]["result"]["protocolVersion"] == "2025-06-18"
    assert r[0]["result"]["serverInfo"]["name"] == "shi-agent"
    names = {t["name"] for t in r[1]["result"]["tools"]}
    assert names == {"status", "recall", "ask", "proposals", "session_open", "session_close"}
    assert not names & {"remember", "approve", "deny", "amend", "resume", "halt"}
    assert "passphrase" not in json.dumps(r[1]["result"]["tools"]).lower()


def test_unknown_protocol_gets_ours(ent):
    m = dict(INIT, params=dict(INIT["params"], protocolVersion="1999-01-01"))
    assert rpc(mcpserver.Server(ent), m)[0]["result"]["protocolVersion"] == mcpserver.PROTOCOLS[0]


def test_ask_registers_a_session_marks_the_turn_and_closes_on_disconnect(ent, monkeypatch):
    stub = Stub(["Hello from the entity."], [ALIGNED])
    monkeypatch.setattr(models, "STUB", stub)
    r = rpc(mcpserver.Server(ent), INIT, call(2, "ask", text="hi there"))
    assert r[1]["result"]["isError"] is False
    assert "Hello from the entity." in text(r[1]) and "selfdiag: aligned" in text(r[1])
    sess = blocks(ent, "session")
    assert [b.payload["event"] for b in sess] == ["open", "close"]
    assert sess[0].payload["harness"] == "claude-code"
    assert sess[1].payload["summary"] == "the harness disconnected" and sess[1].payload["turns"] == 1
    turn = blocks(ent, "turn")[0]
    assert turn.payload["via"] == {"harness": "claude-code", "session": sess[0].seq}
    system = stub.seen[0][1][0]["content"]
    assert "came through claude-code" in system and "another AI" in system
    assert open_entity(ent).chain.verify()[0]


def test_explicit_session_and_harness_name(ent):
    r = rpc(mcpserver.Server(ent, harness_name="codex"), INIT,
            call(2, "session_open", label="refactor", ref="abc-1"), call(3, "session_close", summary="done"))
    opened = json.loads(text(r[1]))
    assert opened["harness"] == "codex" and opened["ref"] == "abc-1"
    s = harness.sessions(open_entity(ent).chain)
    assert len(s) == 1 and s[0]["summary"] == "done" and s[0]["closed_at"] is not None


def test_recall_carries_provenance_and_empty_is_an_answer(ent, monkeypatch):
    from shi_agent import dri
    dri.remember(ent, PASS, "The DRI prefers tea over coffee in the morning.")
    r = rpc(mcpserver.Server(ent), INIT, call(2, "recall", query="tea morning"), call(3, "recall", query="zebra"))
    hit = text(r[1])
    assert "block " in hit and "trust dri" in hit and "tea over coffee" in hit
    assert text(r[2]) == harness.NOTHING
    assert blocks(ent, "session") == [], "reading memory registers nothing"


def test_failed_gate_refuses_everything_but_status_and_writes_nothing(ent):
    db = sqlite3.connect(ent / "chain.db")
    db.execute("UPDATE blocks SET payload=? WHERE seq=1", (json.dumps({"anchor": "x", "text": "forged"}),))
    db.commit()
    db.close()
    before = sqlite3.connect(ent / "chain.db").execute("SELECT COUNT(*) FROM blocks").fetchone()[0]
    r = rpc(mcpserver.Server(ent), INIT, call(2, "status"), call(3, "recall", query="anything"),
            call(4, "ask", text="hi"), call(5, "session_open"))
    st = json.loads(text(r[1]))
    assert st["gate"] == "FAILED" and r[1]["result"]["isError"] is False
    for resp in r[2:]:
        assert resp["result"]["isError"] is True and "REFUSING" in text(resp)
    after = sqlite3.connect(ent / "chain.db").execute("SELECT COUNT(*) FROM blocks").fetchone()[0]
    assert after == before


def test_bad_input_is_an_error_not_a_crash(ent):
    inp = io.BytesIO(b"not json\n" + (json.dumps(call(2, "nope")) + "\n").encode()
                     + (json.dumps({"jsonrpc": "2.0", "id": 3, "method": "resources/list"}) + "\n").encode())
    out = io.BytesIO()
    mcpserver.Server(ent).run(inp, out)
    codes = [json.loads(x)["error"]["code"] for x in out.getvalue().decode().splitlines()]
    assert codes == [-32700, -32602, -32601]


def test_cli_sessions_for_harnesses_without_mcp(ent, capsys, monkeypatch):
    home = ["--home", str(ent)]
    cli.main([*home, "session", "open", "--harness", "claude-code", "--ref", "cc-42"])
    seq = json.loads(capsys.readouterr().out)["session"]
    monkeypatch.setattr(models, "STUB", Stub(["Noted."], [ALIGNED]))
    cli.main([*home, "say", "hello", "--session", str(seq)])
    capsys.readouterr()
    cli.main([*home, "session", "close", "--ref", "cc-42", "--summary", "hook fired"])
    assert json.loads(capsys.readouterr().out)["turns"] == 1
    with pytest.raises(SystemExit, match="already closed"):
        cli.main([*home, "session", "close", "--ref", "cc-42"])
    with pytest.raises(SystemExit, match="not open"):
        cli.main([*home, "say", "again", "--session", str(seq)])
    with pytest.raises(SystemExit, match="harness name"):
        cli.main([*home, "session", "open", "--harness", "../etc"])


def test_cli_recall_and_config_change_nothing(ent, capsys, tmp_path):
    before = (ent / "chain.db").read_bytes()
    cli.main(["--home", str(ent), "recall", "nothing matches this"])
    assert capsys.readouterr().out.strip() == harness.NOTHING
    cli.main(["--home", str(ent), "mcp", "--config"])
    cfg = json.loads(capsys.readouterr().out)
    (srv,) = cfg["mcpServers"].values()
    assert srv["type"] == "stdio" and srv["args"][-1] == "mcp"
    with pytest.raises(SystemExit) as e:
        cli.main(["--home", str(ent), "mcp", "--check"])
    assert e.value.code == 0 and "ready to serve" in capsys.readouterr().out
    assert (ent / "chain.db").read_bytes() == before


def test_console_names_the_harness(ent, monkeypatch):
    from shi_agent import observe
    monkeypatch.setattr(models, "STUB", Stub(["Hi."], [ALIGNED]))
    rpc(mcpserver.Server(ent), INIT, call(2, "ask", text="hi"))
    ch = Chain(ent / "chain.db", readonly=True)
    try:
        said = [observe.sentence(b, None) for b in ch.blocks() if b.kind in ("session", "turn")]
    finally:
        ch.close()
    assert said[0].startswith("claude-code started working with it")
    assert said[1].startswith("Through claude-code, you asked")
    assert said[2].startswith("claude-code finished session")
