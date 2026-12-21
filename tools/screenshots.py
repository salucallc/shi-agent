"""Screenshot the app against a real entity home, for the README. Never run against a home whose
conversation you would not publish: the screenshots show it.

Usage: python tools/screenshots.py ENTITY_HOME OUT_DIR DATE
"""
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

from shi_agent.app import App

SHOTS = [("chat", "/chat", None), ("setup", "/setup", ".core details"), ("overview", "/", None),
         ("turn", "/turn/{turn}", None), ("governance", "/governance", None)]


def main():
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
