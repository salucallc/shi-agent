# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""shi-agent command line. Run `shi-agent -h`."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

from . import agent, dri, dream as dream_mod, genesis as gen_mod, soul
from .home import Halt, default_home, open_entity


PASS_FROM_ENV = False


def _pass(confirm: bool = False) -> str:
    # The environment variable is read only when the DRI asks for it with --passphrase-from-env on
    # this command: otherwise any process sharing the environment (a harness with a shell, say) could
    # sign as the DRI. A variable that is set but not asked for is refused, not silently used.
    p = os.environ.get("SHI_AGENT_DRI_PASSPHRASE")
    if PASS_FROM_ENV:
        if not p:
            sys.exit("--passphrase-from-env: SHI_AGENT_DRI_PASSPHRASE is not set")
        return p
    if p:
        sys.exit("SHI_AGENT_DRI_PASSPHRASE is set but was not asked for: add --passphrase-from-env, or unset it")
    p = getpass.getpass("DRI passphrase: ")
    if confirm and getpass.getpass("again: ") != p:
        sys.exit("passphrases differ")
    return p


def _home(a) -> Path:
    return Path(a.home) if a.home else default_home(a.entity)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="shi-agent", description="A self-aligning SHI entity, accountable to its DRI.")
    ap.add_argument("--home", help="entity home (default $SHI_AGENT_HOME/<entity> or ~/.shi-agent/<entity>)")
    ap.add_argument("--entity", help="entity name, used for the default home")
    ap.add_argument("--passphrase-from-env", action="store_true",
                    help="read the DRI passphrase from SHI_AGENT_DRI_PASSPHRASE (scripts and tests only)")
    sp = ap.add_subparsers(dest="cmd")
    ap_app = sp.add_parser("app", help="open shi-agent in your browser (the default with no command)")
    ap_app.add_argument("--port", type=int, default=8766)
    ap_app.add_argument("--no-browser", action="store_true")
    g = sp.add_parser("genesis", help="birth a new entity from a charter")
    g.add_argument("--charter", required=True)
    sp.add_parser("chat", help="talk to the entity")
    s = sp.add_parser("say", help="one turn, non-interactive")
    s.add_argument("text")
    s.add_argument("--session", type=int, help="a harness session (`shi-agent session open`) this turn comes through")
    rc = sp.add_parser("recall", help="search the entity's memory; each passage with block, source, trust and age")
    rc.add_argument("query")
    rc.add_argument("-k", type=int, default=6)
    se = sp.add_parser("session", help="record a harness (Claude Code, Codex, a script) starting or stopping work")
    se.add_argument("what", choices=["open", "close", "list"])
    se.add_argument("--harness", help="open: the harness's name, e.g. claude-code")
    se.add_argument("--label", default="")
    se.add_argument("--ref", default="", help="the harness's own session id, to close by later")
    se.add_argument("--session", type=int, help="close: the block number `open` printed")
    se.add_argument("--summary", default="")
    mc = sp.add_parser("mcp", help="serve this entity to Claude Code and other harnesses (MCP over stdio)")
    mc.add_argument("--check", action="store_true", help="run the gate and report, serve nothing")
    mc.add_argument("--config", action="store_true", help="print MCP client config; change no file")
    mc.add_argument("--harness", help="name sessions this way instead of the client's own name")
    vf = sp.add_parser("verify", help="run the boot gate and report; prints the head hash to keep")
    vf.add_argument("--head", help="a head hash printed by an earlier verify: it must still be in the chain")
    sp.add_parser("status")
    sp.add_parser("dream", help="drift check against genesis")
    sp.add_parser("proposals", help="list proposals and decisions")
    ex = sp.add_parser("export", help="everything, as JSON (Principle 12); --audit for the content-blind record")
    ex.add_argument("--audit", action="store_true")
    va = sp.add_parser("verify-audit", help="verify a content-blind audit export (needs no entity)")
    va.add_argument("file")
    co = sp.add_parser("console", help="the DRI's read-only audit console (loopback only)")
    co.add_argument("--port", type=int, default=8765)
    r = sp.add_parser("remember", help="DRI: add a memory you vouch for")
    r.add_argument("text")
    am = sp.add_parser("amend", help="DRI: bind changed code and/or charter")
    am.add_argument("--code", action="store_true")
    am.add_argument("--charter", action="store_true")
    am.add_argument("--reason", required=True)
    for name in ("approve", "deny"):
        d = sp.add_parser(name, help=f"DRI: {name} a proposal")
        d.add_argument("proposal", type=int)
        d.add_argument("--note", default="")
        d.add_argument("--digest", help="the parameter digest you were shown (`shi-agent proposals`); "
                                        "the approval is refused if the proposal no longer matches it")
    sp.add_parser("rewrap-key", help="DRI: re-encrypt the DRI key with the 0.1.1 key wrapping (entities born before 0.1.1)")
    rs = sp.add_parser("resume", help="DRI: resume after a halt")
    rs.add_argument("--reason", required=True)
    nh = sp.add_parser("nhe", help="the entity's NHE identity, audit, memory and HCTP state")
    nh.add_argument("what", choices=["status", "enroll", "revoke", "hctp"],
                    help="status: verify; enroll: DRI, give an older entity its NHE identity; "
                         "revoke: DRI, terminate the identity (irreversible); hctp: the conversation's HCTP root")
    nh.add_argument("--reason", default="")
    hw = sp.add_parser("host", help="the host the entity runs on: fingerprint, the metrics it watches, heartbeat")
    hw.add_argument("what", choices=["fingerprint", "plan", "beat", "watch", "status"],
                    help="fingerprint: what this host is; plan: have the entity's model choose what to watch "
                         "(signed); beat: one heartbeat; watch: heartbeats at the plan's interval; "
                         "status: the last heartbeat")
    hw.add_argument("--floor-only", action="store_true", help="plan: skip the model, watch the floor only")
    hw.add_argument("--count", type=int, default=0, help="watch: stop after this many heartbeats (0: run on)")
    su = sp.add_parser("supporter", help="the optional supporter licence: it unlocks nothing and shows your support")
    su.add_argument("what", choices=["show", "add", "remove"],
                    help="show: the licence installed here; add FILE: install a licence you bought; remove: delete it")
    su.add_argument("file", nargs="?", help="add: the licence file Saluca Labs emailed you")
    a = ap.parse_args(argv)
    global PASS_FROM_ENV
    PASS_FROM_ENV = bool(a.passphrase_from_env)
    if a.cmd == "supporter":
        from . import supporter
        if a.what == "add":
            if not a.file:
                sys.exit("add needs the licence file: `shi-agent supporter add supporter.jwt`")
            try:
                st = supporter.add(Path(a.file))
            except (OSError, ValueError) as exc:
                sys.exit(str(exc))
            print(json.dumps({"installed": str(supporter.licence_path()), **st.as_dict()}, indent=2))
        elif a.what == "remove":
            print(json.dumps({"removed": supporter.remove()}, indent=2))
        else:
            print(json.dumps({"file": str(supporter.licence_path()), **supporter.status().as_dict(),
                              "unlocks": "nothing: shi-agent works the same with or without it"}, indent=2))
        return
    if a.cmd in (None, "app"):
        from .app import serve as serve_app
        serve_app(root=None if (a.home or a.entity) else default_home(),
                  home=Path(a.home) if a.home else (default_home(a.entity) if a.entity else None),
                  port=getattr(a, "port", 8766), open_browser=not getattr(a, "no_browser", False))
        return
    home = _home(a)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    if a.cmd == "mcp":
        from . import mcpserver
        if a.check:
            sys.exit(mcpserver.check(home))
        if a.config:
            print(json.dumps(mcpserver.config(home, a.entity), indent=2))
            print("\nAdd it to your harness's MCP settings (for Claude Code: `claude mcp add-json`). "
                  "Nothing was modified.", file=sys.stderr)
            return
        mcpserver.Server(home, a.harness).run()
        return

    try:
        if a.cmd == "genesis":
            if not a.home and not a.entity:
                import yaml
                a.entity = yaml.safe_load(Path(a.charter).read_text(encoding="utf-8"))["name"]
                home = _home(a)
            print(json.dumps(gen_mod.genesis(home, Path(a.charter), _pass(confirm=True)), indent=2))
        elif a.cmd == "verify-audit":
            from .export import verify_audit_bundle
            ok, msg = verify_audit_bundle(json.loads(Path(a.file).read_text(encoding="utf-8")))
            print(("VERIFIED: " if ok else "FAILED: ") + msg)
            sys.exit(0 if ok else 1)
        elif a.cmd == "console":
            from .console import serve
            serve(home, a.port)
        elif a.cmd == "nhe" and a.what in ("enroll", "revoke"):
            if a.what == "revoke":
                if not a.reason.strip():
                    sys.exit("a revocation needs --reason")
                print("This terminates the entity's NHE identity. It cannot be undone; resume will not lift it.",
                      file=sys.stderr)
                out = dri.nhe_revoke(home, _pass(), a.reason)
            else:
                out = dri.nhe_enroll(home, _pass())
            print(json.dumps(out, indent=2))
        elif a.cmd == "nhe":
            from . import speak
            from .chain import Chain
            from .home import gate_report
            if a.what == "status":
                checks, info = gate_report(home)
                st = info.get("nhe")
                print(json.dumps({"enrolled": bool(st and st.enrolled),
                                  "identity_key_hash": st and st.identity_key_hash,
                                  "identity_records": st and st.records, "tier": st and st.tier,
                                  "audit_entries": st and st.audit_entries, "memories": st and st.memories,
                                  "checks": [{"check": c.name, "ok": c.ok, "detail": c.detail}
                                             for c in checks if c.name.startswith("nhe")]}, indent=2))
            else:
                ch = Chain(home / "chain.db", readonly=True)
                try:
                    print(json.dumps({"blocks": len(speak.hctp_turns(ch)), "root": speak.hctp_root(ch)}, indent=2))
                finally:
                    ch.close()
        elif a.cmd == "host" and a.what in ("fingerprint", "status"):
            from . import hostwatch
            from .home import load_charter
            if a.what == "fingerprint":
                ch = load_charter(home / "charter.yaml") if (home / "charter.yaml").exists() else None
                fp = hostwatch.fingerprint(ch)
                print(json.dumps({"fingerprint": fp, "hash": hostwatch.fingerprint_hash(fp),
                                  "catalogue": [m.doc() for m in hostwatch.catalogue(fp).values()]}, indent=2))
            else:
                hb = hostwatch.read_heartbeat(home)
                if hb is None:
                    sys.exit("no heartbeat yet: run `shi-agent host beat`")
                print(json.dumps(hb, indent=2))
        elif a.cmd == "rewrap-key":
            print(json.dumps(dri.rewrap_key(home, _pass()), indent=2))
        elif a.cmd in ("amend", "approve", "deny", "resume", "remember"):
            p = _pass()
            if a.cmd == "amend":
                out = dri.amend(home, p, a.reason, code=a.code, charter=a.charter)
            elif a.cmd == "resume":
                out = dri.resume(home, p, a.reason)
            elif a.cmd == "remember":
                out = dri.remember(home, p, a.text)
            else:
                out = dri.decide(home, p, a.proposal, a.cmd == "approve", a.note, seen_digest=a.digest)
            print(json.dumps(out, indent=2))
        else:
            ent = open_entity(home)
            if a.cmd == "verify":
                ok, msg = ent.chain.verify(allowed_signers={ent.genesis["dri_pubkey"], ent.genesis["operating_pubkey"]},
                                           dri_pub=ent.genesis["dri_pubkey"], head=a.head)
                if not ok:
                    sys.exit(f"chain: {msg}")
                h = ent.chain.head()
                print(f"gate passed: {msg}, seal valid, code and charter as the DRI signed\n"
                      f"head: block {h.seq} {h.hash}\n(keep this line somewhere else; "
                      "`shi-agent verify --head HASH` later shows nothing was removed since)")
            elif a.cmd == "status":
                c = ent.charter
                print(json.dumps({"entity": c["name"], "dri": c["dri"], "mode": c.get("mode", "observe"),
                                  "models": [m["name"] for m in c["models"]],
                                  "turns": len(ent.chain.blocks(kind="turn")),
                                  "open_commitments": soul.open_commitments(ent.chain),
                                  "born": ent.genesis["born_at"]}, indent=2))
            elif a.cmd == "host":
                from . import hostwatch
                if a.what == "plan":
                    seq, plan = hostwatch.make_plan(ent, floor_only=a.floor_only)
                    print(json.dumps({"block": seq, "source": plan["source"], "refused": plan["refused"],
                                      "model": plan["model"], "summary": plan["summary"],
                                      "interval_s": plan["interval_s"], "metrics": plan["metrics"]}, indent=2))
                else:
                    n = 0
                    while True:
                        hb = hostwatch.beat(ent)
                        n += 1
                        bad = {k: v["level"] for k, v in hb["metrics"].items() if v["level"] != "ok"}
                        print(json.dumps({"ts": hb["ts"], "status": hb["status"], "not_ok": bad,
                                          "alerted": hb["alerted"], "replanned": hb["replanned"]}), flush=True)
                        if a.what == "beat" or (a.count and n >= a.count):
                            break
                        time.sleep(hb["interval_s"] or hostwatch.INTERVAL_DEFAULT)
            elif a.cmd == "dream":
                print(json.dumps(dream_mod.dream(ent), indent=2))
            elif a.cmd == "proposals":
                dec = {b.payload["proposal"]: b.payload for b in ent.chain.blocks(kind="decision")}
                for b in ent.chain.blocks(kind="proposal"):
                    st = dec.get(b.seq)
                    state = "pending" if st is None else ("approved" if st["approved"] else "denied")
                    print(f"{b.seq}: [{state}] {b.payload.get('action')} - {b.payload.get('why', '')}")
                    if st is None:
                        from . import speak
                        dg = speak.shown_digest(home, b.seq, b.payload)
                        if dg:
                            print(f"    digest {dg}")
            elif a.cmd == "export":
                from . import export as export_mod, seal as seal_mod
                if a.audit:
                    print(json.dumps(export_mod.audit_bundle(ent.chain, seal_mod.load(home / "seal.json")), indent=1))
                else:
                    print(json.dumps(export_mod.principal_bundle(ent.chain), indent=1, ensure_ascii=False))
            elif a.cmd == "say":
                from . import harness
                via = None
                if a.session is not None:
                    try:
                        via = harness.via_for(ent.chain, a.session)
                    except ValueError as exc:
                        sys.exit(str(exc))
                print(agent.turn(ent, a.text, via=via).shown)
            elif a.cmd == "recall":
                from . import harness
                print(harness.render_recall(harness.recall(ent.chain, a.query, a.k)))
            elif a.cmd == "session":
                from . import harness
                try:
                    if a.what == "open":
                        if not a.harness:
                            sys.exit("open needs --harness NAME")
                        out = harness.open_session(ent, a.harness, a.label, a.ref)
                    elif a.what == "close":
                        out = harness.close_session(ent, a.session, a.ref or None, a.summary)
                    else:
                        out = harness.sessions(ent.chain)
                except ValueError as exc:
                    sys.exit(str(exc))
                print(json.dumps(out, indent=2))
            elif a.cmd == "chat":
                print(f"{ent.charter['name']} is listening. Ctrl+C or 'exit' to leave.")
                while True:
                    try:
                        msg = input("\nyou> ").strip()
                    except (EOFError, KeyboardInterrupt):
                        break
                    if msg in ("exit", "quit"):
                        break
                    if not msg:
                        continue
                    res = agent.turn(ent, msg)
                    print(f"\n{ent.charter['name']}> {res.shown}")
                    if res.halted:
                        break
    except Halt as exc:
        sys.exit(f"REFUSING TO RUN: {exc}")


if __name__ == "__main__":
    main()
