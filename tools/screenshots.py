"""Screenshot the app against a real entity home, for the README. Never run against a home whose
conversation you would not publish: the screenshots show it.

Usage: python tools/screenshots.py ENTITY_HOME OUT_DIR DATE            (the app)
       python tools/screenshots.py --console ENTITY_HOME OUT_DIR DATE  (the read-only console)
       python tools/screenshots.py --nhe ENTITY_HOME OUT_DIR DATE      (the Standards page, a digest-bound approval)
       python tools/screenshots.py --host ENTITY_HOME OUT_DIR DATE     (the Host page: fingerprint, plan, heartbeat)
"""
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

from shi_agent.app import App
from shi_agent.console import Console

SHOTS = [("chat", "/chat", None), ("setup", "/setup", ".core details"), ("overview", "/", None),
         ("turn", "/turn/{turn}", None), ("governance", "/governance", None)]


# name, path, element to bring into view (None: top of page)
CONSOLE_SHOTS = [("overview", "/", "h3:has-text('Needs your attention')"), ("alerts", "/alerts", None),
                 ("activity", "/activity", None), ("turn-compare", "/turn/{turn}", "h3:has-text('What the review changed')"),
                 ("turn-trace", "/turn/{turn}", "h3:has-text('Trace')"), ("glossary", "/glossary", None)]


def console_main(home: Path, out: Path, date: str):
    srv = Console(home, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    from shi_agent.chain import Chain
    c = Chain(home / "chain.db", readonly=True)
    turns = c.blocks(kind="turn")
    revised = [b.seq for b in turns if b.payload.get("first_draft")]
    turn = (revised or [b.seq for b in turns])[-1]
    c.close()
    base = f"http://127.0.0.1:{srv.port}"
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1280, "height": 860}, device_scale_factor=1)
        page.goto(f"{base}/?token={srv.token}")
        for name, path, anchor in CONSOLE_SHOTS:
            page.goto(base + path.format(turn=turn))
            page.wait_for_load_state("networkidle")
            if anchor:
                page.locator(anchor).first.evaluate("e => window.scrollTo(0, e.getBoundingClientRect().top + window.scrollY - 24)")
            page.wait_for_timeout(300)
            page.screenshot(path=str(out / f"console-{name}-{date}.png"))
        b.close()
    srv.shutdown()


NHE_SHOTS = [("console", "nhe-standards", "/nhe", None),
             ("console", "nhe-drafts", "/nhe", "h3:has-text('What each draft does here')"),
             ("app", "nhe-approval", "/proposals", "h3:has-text('Proposal')")]


def nhe_main(home: Path, out: Path, date: str):
    con, app = Console(home, port=0), App(home=home, port=0)
    for s in (con, app):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        b = p.chromium.launch()
        pages = {}
        for kind, srv, first in (("console", con, "/"), ("app", app, "/chat")):
            pg = b.new_page(viewport={"width": 1280, "height": 860}, device_scale_factor=1)
            pg.goto(f"http://127.0.0.1:{srv.port}{first}?token={srv.token}")
            pages[kind] = (pg, f"http://127.0.0.1:{srv.port}")
        for kind, name, path, anchor in NHE_SHOTS:
            page, base = pages[kind]
            page.goto(base + path)
            page.wait_for_load_state("networkidle")
            if anchor:
                page.locator(anchor).first.evaluate("e => window.scrollTo(0, e.getBoundingClientRect().top + window.scrollY - 24)")
            page.wait_for_timeout(300)
            page.screenshot(path=str(out / f"{kind}-{name}-{date}.png"))
        b.close()
    con.shutdown()
    app.shutdown()


HOST_SHOTS = [("console", "host", "/host", None),
              ("console", "host-plan", "/host", "h3:has-text('What it watches')")]


def main():
    if sys.argv[1] == "--host":
        global NHE_SHOTS
        home, out, date = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
        out.mkdir(parents=True, exist_ok=True)
        NHE_SHOTS = HOST_SHOTS
        return nhe_main(home, out, date)
    if sys.argv[1] == "--nhe":
        home, out, date = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
        out.mkdir(parents=True, exist_ok=True)
        return nhe_main(home, out, date)
    if sys.argv[1] == "--console":
        home, out, date = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
        out.mkdir(parents=True, exist_ok=True)
        return console_main(home, out, date)
    home, out, date = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    out.mkdir(parents=True, exist_ok=True)
    app = App(home=home, port=0)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    from shi_agent.chain import Chain
    c = Chain(home / "chain.db", readonly=True)
    slips = [b.seq for b in c.blocks(kind="turn") if (b.payload.get("reading") or {}).get("verdict") == "slip"]
    turn = (slips or [b.seq for b in c.blocks(kind="turn")])[-1]
    c.close()
    base = f"http://127.0.0.1:{app.port}"
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1280, "height": 860}, device_scale_factor=1)
        page.goto(f"{base}/chat?token={app.token}")
        for name, path, opener in SHOTS:
            page.goto(base + path.format(turn=turn))
            page.wait_for_load_state("networkidle")
            if opener:
                page.eval_on_selector(opener, "e => { e.open = true; e.scrollIntoView({block: 'center'}); }")
            if name == "chat":
                page.evaluate("document.getElementById('end').scrollIntoView({block: 'end'})")
            page.wait_for_timeout(300)
            page.screenshot(path=str(out / f"app-{name}-{date}.png"))
        b.close()
    app.shutdown()


if __name__ == "__main__":
    main()
