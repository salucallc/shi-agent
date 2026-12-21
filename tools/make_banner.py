"""Render docs/img/banner-<date>.jpg (1200 x 300) and the social preview (1280 x 640) in the Saluca Labs
repo-banner style (C:/AI/saluca-labs-graphics-2026-10-23). Playwright, Chromium.

Usage: python tools/make_banner.py PORTRAIT.jpg OUT_DIR DATE
"""
import base64
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

TITLE = "SHI-AGENT"
EYEBROW = "SALUCA LABS <em>//</em> SHI"
LEDE = ("A self-aligning Synthetic Human Intellect entity, accountable to one person: a sealed constitution, "
        "a signed local record, an outside review of every reply, and an app to run it all. FSL-1.1-Apache.")

CSS = """
*{margin:0;padding:0;box-sizing:border-box}
body{width:%(w)dpx;height:%(h)dpx;overflow:hidden;background:#0a0b14;font-family:'Segoe UI',system-ui,sans-serif}
.bg{position:absolute;inset:0;background:
  radial-gradient(ellipse 60%% 90%% at 70%% 110%%,rgba(190,40,150,.28),transparent 70%%),
  radial-gradient(ellipse 50%% 80%% at 10%% -10%%,rgba(40,200,230,.12),transparent 70%%),
  linear-gradient(90deg,#0b0d1a,#120d1e 70%%,#0c0a16)}
.grid{position:absolute;inset:0;background-image:repeating-linear-gradient(0deg,rgba(255,255,255,.025) 0 1px,transparent 1px 4px)}
.portrait{position:absolute;right:0;top:0;height:100%%;width:%(pw)dpx;background:url(data:image/jpeg;base64,%(img)s) center 18%%/cover}
.portrait:before{content:"";position:absolute;inset:0;background:linear-gradient(90deg,#0d0b19 0%%,rgba(13,11,25,.35) 22%%,transparent 45%%)}
.rule{position:absolute;right:%(pw)dpx;top:0;bottom:0;width:2px;background:linear-gradient(#36d6f0,#d23cb4)}
.c{position:absolute;width:22px;height:22px;border-color:#36d6f0;border-style:solid}
.c.tl{left:24px;top:24px;border-width:2px 0 0 2px}.c.bl{left:24px;bottom:24px;border-width:0 0 2px 2px;border-color:#e0409c}
.c.tr{right:24px;top:24px;border-width:2px 2px 0 0}.c.br{right:24px;bottom:24px;border-width:0 2px 2px 0;border-color:#e0409c}
.txt{position:absolute;left:52px;top:%(top)dpx;width:%(tw)dpx}
.eye{font:600 %(eye)dpx 'Bahnschrift','Segoe UI',sans-serif;letter-spacing:.28em;color:#d8dbe6}
.eye em{font-style:normal;color:#36d6f0}
h1{font:600 %(h1)dpx 'Bahnschrift','Segoe UI',sans-serif;letter-spacing:.04em;margin:6px 0 10px;
   background:linear-gradient(#ffffff,#b9bdc9 55%%,#8a8e9c);-webkit-background-clip:text;color:transparent}
.line{height:2px;width:%(lw)dpx;background:linear-gradient(90deg,#36d6f0,#e0409c 70%%,transparent);margin-bottom:16px}
p{font-size:%(p)dpx;line-height:1.45;color:#c9ccd8}
"""


def render(page, img, w, h, pw, out, big):
    vals = dict(w=w, h=h, pw=pw, img=img, top=40 if not big else 150, tw=w - pw - 110,
                eye=12 if not big else 18, h1=50 if not big else 84, lw=320 if not big else 480, p=15 if not big else 22)
    html = (f"<html><head><meta charset='utf-8'><style>{CSS % vals}</style></head><body>"
            "<div class=bg></div><div class=grid></div><div class=portrait></div><div class=rule></div>"
            "<i class='c tl'></i><i class='c tr'></i><i class='c bl'></i><i class='c br'></i>"
            f"<div class=txt><div class=eye>{EYEBROW}</div><h1>{TITLE}</h1><div class=line></div><p>{LEDE}</p></div>"
            "</body></html>")
    page.set_viewport_size({"width": w, "height": h})
    page.set_content(html)
    page.wait_for_timeout(300)
    page.screenshot(path=str(out), type="jpeg" if str(out).endswith(".jpg") else "png", quality=90
                    if str(out).endswith(".jpg") else None)


def main():
    portrait, out_dir, date = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    out_dir.mkdir(parents=True, exist_ok=True)
    img = base64.b64encode(portrait.read_bytes()).decode()
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        render(page, img, 1200, 300, 340, out_dir / f"banner-{date}.jpg", False)
        render(page, img, 1280, 640, 500, out_dir / f"social-preview-{date}.png", True)
        b.close()


if __name__ == "__main__":
    main()
