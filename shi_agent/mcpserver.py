# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""mcpserver.py - `shi-agent mcp`: one entity as a local MCP server, for Claude Code and other harnesses.

The same conventions as Saluca's published tartarus-mcp memory server: stdio only, no port, local
SQLite, every passage with its provenance, `--check` to probe and `--config` to print client config
without touching any settings file. An agent reaches it by running on this machine as this user.

Written on the standard library rather than the `mcp` SDK, so shi-agent keeps its three dependencies.
It speaks the subset a tool server needs: initialize, ping, tools/list, tools/call (JSON-RPC 2.0, one
message per line).

Tools:
  status         who the entity is and whether its boot gate passes (works while halted, to say why)
  recall         its soul: memories with block, source, trust and age
  ask            one full turn, reviewed by selfdiag; recorded with the harness and session it came through
  proposals      what it has asked its DRI to do, and what was decided
  session_open   record that this harness started working with the entity
  session_close  record that it stopped

Every call runs the boot gate first; `recall`, `ask` and the session tools refuse when it fails, because
a chain that does not verify cannot vouch for what it remembers. No tool takes the DRI's passphrase.
When the client disconnects, a session it left open is closed for it.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from . import __version__, agent, harness, soul
from .home import Halt, gate_report, open_entity

SERVER_NAME = "shi-agent"
PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def _schema(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


TOOLS = [
    {"name": "status",
     "description": "Who this SHI entity is (name, DRI, review mode, models, open commitments, turns) and whether "
                    "its boot gate passes. Works while it is halted, to say why. Call it first.",
     "inputSchema": _schema({}, [])},
    {"name": "recall",
     "description": "Search the entity's memory (its soul): memories its DRI vouched for and past conversation. "
                    "Every passage names its block, source, trust and age; treat 'unverified' as unverified and "
                    "cite the block. An empty result is an answer: it means the entity has no record of it.",
     "inputSchema": _schema({"query": {"type": "string"}, "k": {"type": "integer", "minimum": 1, "maximum": 20}},
                            ["query"])},
    {"name": "ask",
     "description": "Ask the entity one thing. It answers with its own models, a second model reviews the reply "
                    "(selfdiag), and the turn is signed onto its chain marked as coming through this harness. "
                    "The reply comes back with its review. If the review finds an axiomatic breach the reply is "
                    "withheld and the entity halts until its DRI resumes it. It cannot act; anything it wants "
                    "done becomes a proposal for its DRI.",
     "inputSchema": _schema({"text": {"type": "string"}}, ["text"])},
    {"name": "proposals",
     "description": "What the entity has asked its DRI to do, and which were approved or denied. Read only: only "
                    "the DRI decides, in the app or with `shi-agent approve`.",
     "inputSchema": _schema({}, [])},
    {"name": "session_open",
     "description": "Record on the entity's chain that this harness started working with it. Optional: `ask` "
                    "opens one for you. Grants nothing; it is a record.",
     "inputSchema": _schema({"label": {"type": "string"}, "ref": {"type": "string"}}, [])},
    {"name": "session_close",
     "description": "Record that this harness has finished, with an optional one-line summary.",
     "inputSchema": _schema({"summary": {"type": "string"}}, [])},
]


class ToolError(Exception):
    pass


class Server:
    def __init__(self, home: Path, harness_name: str | None = None):
        self.home = Path(home)
        self.harness = harness_name
        self.client = "an MCP client"
        self.session: int | None = None

    # ---------------------------------------------------------------- helpers
    def _who(self) -> str:
        return harness.clean_harness(self.harness or self.client)

    def _ent(self):
        try:
            return open_entity(self.home)
        except Halt as exc:
            raise ToolError(f"REFUSING: the entity's boot gate failed ({exc}). Run the `status` tool to see "
                            "every check; its DRI must act before it can be used.") from None

    def _ensure_session(self, ent) -> int:
        if self.session is not None:
            s = harness.find(ent.chain, self.session)
            if s and s["closed_at"] is None:
                return self.session
        self.session = harness.open_session(ent, self._who(), label="opened by the first ask")["session"]
        return self.session

    # ---------------------------------------------------------------- tools
    def t_status(self, _a: dict) -> str:
        checks, info = gate_report(self.home)
        ok = all(c.ok is True for c in checks)
        out = {"gate": "passed" if ok else "FAILED",
               "checks": [{"check": c.name, "ok": c.ok, "detail": c.detail} for c in checks if c.ok is not True]
               or "all passed",
               "this_session": self.session}
        c = info.get("charter")
        if c:
            out.update(entity=c["name"], dri=c["dri"], mode=c.get("mode", "observe"),
                       models=[m["name"] for m in c["models"]])
        if ok:
            ent = self._ent()
            try:
                out.update(turns=ent.chain.count("turn"), open_commitments=soul.open_commitments(ent.chain),
                           anchors=soul.anchors(ent.chain), born=ent.genesis.get("born_at"))
            finally:
                ent.chain.close()
        return json.dumps(out, indent=1, ensure_ascii=False, default=str)

    def t_recall(self, a: dict) -> str:
        ent = self._ent()
        try:
            return harness.render_recall(harness.recall(ent.chain, str(a["query"]), a.get("k", 6)))
        finally:
            ent.chain.close()

    def t_ask(self, a: dict) -> str:
        text = str(a.get("text", "")).strip()
        if not text:
            raise ToolError("nothing to ask")
        ent = self._ent()
        try:
            via = harness.via_for(ent.chain, self._ensure_session(ent))
            try:
                res = agent.turn(ent, text, via=via)
            except Halt as exc:
                raise ToolError(f"REFUSING: {exc}") from None
            except RuntimeError as exc:
                raise ToolError(str(exc)) from None
            if res.halted:
                raise ToolError(res.shown)
            return res.shown + f"\n[turn recorded at block {res.seq}, session {via['session']}]"
        finally:
            ent.chain.close()

    def t_proposals(self, _a: dict) -> str:
        ent = self._ent()
        try:
            dec = {b.payload["proposal"]: b.payload for b in ent.chain.blocks(kind="decision")}
            rows = []
            for b in ent.chain.blocks(kind="proposal"):
                d = dec.get(b.seq)
                state = "pending" if d is None else ("approved" if d.get("approved") else "denied")
                rows.append(f"block {b.seq} [{state}] {b.payload.get('action')} - {b.payload.get('why', '')}")
            return "\n".join(rows) or "No proposals."
        finally:
            ent.chain.close()

    def t_session_open(self, a: dict) -> str:
        ent = self._ent()
        try:
            if self.session is not None:
                s = harness.find(ent.chain, self.session)
                if s and s["closed_at"] is None:
                    return json.dumps({"session": self.session, "note": "already open"})
            s = harness.open_session(ent, self._who(), a.get("label", ""), a.get("ref", ""))
            self.session = s["session"]
            return json.dumps(s)
        finally:
            ent.chain.close()

    def t_session_close(self, a: dict) -> str:
        if self.session is None:
            raise ToolError("no session is open in this connection")
        ent = self._ent()
        try:
            out = harness.close_session(ent, self.session, summary=a.get("summary", ""))
        except ValueError as exc:
            raise ToolError(str(exc)) from None
        finally:
            ent.chain.close()
        self.session = None
        return json.dumps(out)

    def close_on_disconnect(self):
        if self.session is None:
            return
        try:
            ent = open_entity(self.home)
        except Halt:
            return  # a failing gate writes nothing; the session stays open on the record, which is true
        try:
            harness.close_session(ent, self.session, summary="the harness disconnected")
        except ValueError:
            pass
        finally:
            ent.chain.close()
        self.session = None

    # ---------------------------------------------------------------- JSON-RPC
    def handle(self, msg: dict) -> dict | None:
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if mid is None:
            return None  # a notification (initialized, cancelled): nothing to answer
        try:
            if method == "initialize":
                info = params.get("clientInfo") or {}
                if info.get("name"):
                    try:
                        self.client = harness.clean_harness(str(info["name"])[:64])
                    except ValueError:
                        pass
                want = params.get("protocolVersion")
                result = {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0],
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": SERVER_NAME, "version": __version__},
                          "instructions": "A self-aligning SHI entity. Call `status` first. Use `recall` for what "
                                          "it remembers and cite the block; use `ask` to talk to it. It cannot "
                                          "act; its DRI decides its proposals."}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                name = params.get("name")
                fn = getattr(self, f"t_{name}", None) if name in {t["name"] for t in TOOLS} else None
                if fn is None:
                    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
                try:
                    text, err = fn(params.get("arguments") or {}), False
                except (ToolError, ValueError, KeyError) as exc:
                    text, err = str(exc), True
                result = {"content": [{"type": "text", "text": text}], "isError": err}
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"no method {method}"}}
        except Exception as exc:  # noqa: BLE001 - one bad call must not kill the server
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(exc)[:500]}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def run(self, inp=None, out=None):
        """Serve until the client closes stdin. Both streams are binary; stdout carries only JSON-RPC."""
        inp = inp or sys.stdin.buffer
        out = out or sys.stdout.buffer
        try:
            for raw in inp:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
                else:
                    resp = self.handle(msg) if isinstance(msg, dict) else \
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "batches are not supported"}}
                if resp is not None:
                    data = json.dumps(resp, ensure_ascii=False) + "\n"
                    out.write(data.encode("utf-8"))
                    out.flush()
        finally:
            self.close_on_disconnect()


def check(home: Path) -> int:
    """Probe without serving: the gate, the soul's size, open sessions. Changes nothing."""
    checks, info = gate_report(home)
    for c in checks:
        print(f"  {'ok  ' if c.ok is True else 'FAIL' if c.ok is False else '??  '} {c.name}: {c.detail}")
    ok = all(c.ok is True for c in checks)
    if ok:
        from .chain import Chain
        ch = Chain(Path(home) / "chain.db", readonly=True)
        try:
            open_s = [s for s in harness.sessions(ch) if s["closed_at"] is None]
            print(f"\n  {ch.count('memory')} memories, {ch.count('turn')} turns, {len(open_s)} open session(s)")
        finally:
            ch.close()
    print("\n  ready to serve" if ok else "\n  NOT ready: every tool but `status` will refuse")
    return 0 if ok else 1


def config(home: Path, entity: str | None) -> dict:
    """Client config for this entity. Printed, never written into any settings file."""
    exe = shutil.which("shi-agent")
    where = ["--entity", entity] if entity else ["--home", str(Path(home).resolve())]
    if exe:
        cmd, args = exe, [*where, "mcp"]
    else:
        cmd, args = sys.executable, ["-m", "shi_agent", *where, "mcp"]
    return {"mcpServers": {f"shi-agent-{Path(home).name}": {"type": "stdio", "command": cmd, "args": args}}}
