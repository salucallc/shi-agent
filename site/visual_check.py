"""visual_check.py - render a page at 1280x900, 390x844 and 360x780 and measure it.

    python site/visual_check.py <url> <out_dir> <prefix> --axe <axe.min.js> [--closeup <css selector> <name>] [--theme light|dark]

Writes <prefix>-hero-1280x900.png, <prefix>-full-desktop.png, <prefix>-mobile-390x844.png, <prefix>-mobile-360x780.png
(and <prefix>-<name>.png for a closeup) plus check-report.json in out_dir. Per viewport:
horizontal overflow in px, axe-core WCAG 2.0/2.1/2.2 A and AA violations, controls smaller
than 44x44 (a link inside running text is exempt, per WCAG 2.5.8, and counted separately;
a <label> is not counted, its control is), page errors, and a clipped divisions rail (it scrolls, or a link
ends past the viewport or the rail). --known-error names an expected
error; it is moved to known_errors in the report, never dropped. Exit 1 when any of overflow, axe, small targets or errors is non-zero;
exit 2 when the page or axe cannot be loaded (cannot tell is not a pass).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

RAIL_JS = r"""() => {
  // the Saluca divisions rail: every link fully inside the viewport and the rail not scrolling
  const nav = document.querySelector('nav[aria-label="Saluca divisions"]');
  if (!nav) return {present: false, clipped: ["no divisions rail"]};
  const out = {present: true, scroll: nav.scrollWidth - nav.clientWidth, clipped: []};
  if (out.scroll > 0) out.clipped.push(`rail scrolls by ${out.scroll}px`);
  for (const a of nav.querySelectorAll('a')) {
    const r = a.getBoundingClientRect();
    if (r.right > window.innerWidth + 0.5 || r.left < -0.5 || r.right > nav.getBoundingClientRect().right + 0.5)
      out.clipped.push(`${a.textContent.trim()} right=${Math.round(r.right)}`);
  }
  return out;
}"""

TARGETS_JS = r"""() => {
  const out = {small: [], inline_exempt: 0, checked: 0};
  const sel = 'a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button]';
  for (const el of document.querySelectorAll(sel)) {
    const r = el.getBoundingClientRect(); const cs = getComputedStyle(el);
    if (r.width === 0 || r.height === 0 || cs.visibility === 'hidden' || cs.display === 'none') continue;
    if (r.right <= 0 || r.bottom <= 0) continue;  // parked off-screen until focused (skip links)
    if (el.closest('[aria-hidden="true"]')) continue;
    out.checked++;
    if (r.width >= 44 && r.height >= 44) continue;
    const p = el.parentElement;
    const inText = el.tagName === 'A' && cs.display === 'inline' && p && /^(P|LI|TD|DD|SPAN|FIGCAPTION|FOOTER|SMALL|EM|STRONG)$/.test(p.tagName)
      && (p.textContent || '').trim().length > (el.textContent || '').trim().length + 20;
    if (inText) { out.inline_exempt++; continue; }
    out.small.push({tag: el.tagName, text: (el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 40), w: Math.round(r.width), h: Math.round(r.height)});
  }
  return out;
}"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url"); ap.add_argument("out"); ap.add_argument("prefix")
    ap.add_argument("--axe", required=True, help="path to axe-core axe.min.js")
    ap.add_argument("--closeup", nargs=2, metavar=("SELECTOR", "NAME"))
    ap.add_argument("--known-error", action="append", default=[],
                    help="substring of a page error that is expected and named in the report (e.g. a widget bound to another host)")
    ap.add_argument("--theme", choices=("light", "dark"), help="force the page theme (shi-theme in localStorage and prefers-color-scheme)")
    ap.add_argument("--expect-default-theme", choices=("light", "dark"),
                    help="in a fresh context whose OS prefers the OTHER scheme, the page must paint this theme with no saved "
                         "choice; then the toggle must switch it and the choice must survive a reload")
    a = ap.parse_args()
    axe = Path(a.axe).read_text(encoding="utf-8")
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    report = {"url": a.url, "viewports": {}}
    with sync_playwright() as p:
        b = p.chromium.launch()
        if a.expect_default_theme:
            want = a.expect_default_theme; other = "light" if want == "dark" else "dark"
            ctx = b.new_context(viewport={"width": 1280, "height": 900}, color_scheme=other)
            pg = ctx.new_page()
            r = pg.goto(a.url, wait_until="commit")
            pg.wait_for_selector("html")
            first = pg.evaluate("document.documentElement.dataset.theme || null")  # before load, as close to first paint as we can read
            pg.wait_for_load_state("load")
            loaded = pg.evaluate("[document.documentElement.dataset.theme, getComputedStyle(document.documentElement).backgroundColor]")
            pg.screenshot(path=str(out / f"{a.prefix}-default-{want}-os-{other}-1280x900.png"))
            pg.click("#theme"); pg.wait_for_timeout(300)
            toggled = pg.evaluate("document.documentElement.dataset.theme")
            pg.reload(wait_until="load")
            persisted = pg.evaluate("document.documentElement.dataset.theme")
            pg.screenshot(path=str(out / f"{a.prefix}-after-toggle-reload-1280x900.png"))
            ctx.close()
            report["default_theme"] = {"os_prefers": other, "want": want, "at_commit": first, "after_load": loaded[0],
                                       "html_background": loaded[1], "after_toggle": toggled, "after_reload": persisted,
                                       "pass": first == want and loaded[0] == want and toggled == other and persisted == other}
        # First, the page under its own CSP, as served: a blocked script, font or image is an error here.
        # axe is injected as an inline script, which that CSP rightly refuses, so the measured passes
        # below run with bypass_csp; this pass is what keeps them honest.
        pg = b.new_page(viewport={"width": 1280, "height": 900}, color_scheme=a.theme or "light")
        if a.theme:
            pg.add_init_script(f"try{{localStorage.setItem('shi-theme','{a.theme}')}}catch(e){{}}")
        csp_errors: list[str] = []
        pg.on("console", lambda m: csp_errors.append(f"console.{m.type}: {m.text[:200]}") if m.type == "error" else None)
        pg.on("pageerror", lambda e: csp_errors.append(f"pageerror: {e}"))
        r0 = pg.goto(a.url, wait_until="load"); pg.wait_for_timeout(1500)
        if r0 is None or r0.status >= 400:
            print(f"CANNOT TELL: {a.url} returned {r0.status if r0 else 'nothing'}"); return 2
        pg.evaluate("document.fonts.ready")
        report["csp_pass"] = {"csp_header": (r0.headers.get("content-security-policy") or "")[:400],
                              "errors": csp_errors,
                              "fonts_loaded": sorted({f"{x['family']} {x['weight']}" for x in pg.evaluate(
                                  "[...document.fonts].filter(f => f.status === 'loaded').map(f => ({family: f.family, weight: f.weight}))")})}
        pg.close()
        for name, w, h in (("desktop", 1280, 900), ("mobile", 390, 844), ("narrow", 360, 780)):
            pg = b.new_page(viewport={"width": w, "height": h}, device_scale_factor=1 if name == "desktop" else 2,
                            color_scheme=a.theme or "light", bypass_csp=True)
            if a.theme:
                pg.add_init_script(f"try{{localStorage.setItem('shi-theme','{a.theme}')}}catch(e){{}}")
            errors: list[str] = []
            pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            pg.on("console", lambda m: errors.append(f"console.{m.type}: {m.text} @ {(m.location or {}).get('url', '')[:100]}") if m.type == "error" and not m.text.startswith("Failed to load resource") else None)
            pg.on("response", lambda r: errors.append(f"http {r.status}: {r.url[:120]}") if r.status >= 400 else None)
            resp = pg.goto(a.url, wait_until="load"); pg.wait_for_timeout(1500)
            if resp is None or resp.status >= 400:
                print(f"CANNOT TELL: {a.url} returned {resp.status if resp else 'nothing'}"); return 2
            pg.evaluate("document.fonts.ready")
            overflow = pg.evaluate("Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - window.innerWidth")
            pg.add_script_tag(content=axe)
            res = pg.evaluate("async () => (await axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']}})).violations.map(v => ({id: v.id, impact: v.impact, nodes: v.nodes.length, sample: v.nodes.slice(0,3).map(n => n.target.join(' '))}))")
            tg = pg.evaluate(TARGETS_JS)
            rail = pg.evaluate(RAIL_JS)
            fonts = pg.evaluate("[...document.fonts].filter(f => f.status === 'loaded').map(f => f.family + ' ' + f.weight)")
            if name == "desktop":
                pg.screenshot(path=str(out / f"{a.prefix}-hero-1280x900.png"))
                pg.screenshot(path=str(out / f"{a.prefix}-full-desktop.png"), full_page=True)
                if a.closeup:
                    pg.locator(a.closeup[0]).first.screenshot(path=str(out / f"{a.prefix}-{a.closeup[1]}.png"))
            else:
                pg.screenshot(path=str(out / f"{a.prefix}-mobile-{w}x{h}.png"))
            report["viewports"][name] = {"size": [w, h], "overflow_px": overflow, "axe_violations": res,
                                         "small_targets": tg["small"], "targets_checked": tg["checked"],
                                         "inline_text_links_exempt": tg["inline_exempt"], "page_errors": errors,
                                         "rail_clipped": rail["clipped"],
                                         "fonts_loaded": sorted(set(fonts))}
            pg.close()
        b.close()
    for v in report["viewports"].values():
        v["known_errors"] = [e for e in v["page_errors"] if any(k in e for k in a.known_error)]
        v["page_errors"] = [e for e in v["page_errors"] if e not in v["known_errors"]]
    report["known_error_patterns"] = a.known_error
    bad = {k: (v["overflow_px"] != 0) + len(v["axe_violations"]) + len(v["small_targets"]) + len(v["page_errors"]) + len(v["rail_clipped"]) for k, v in report["viewports"].items()}
    cp = report["csp_pass"]
    bad["csp_pass"] = len(cp["errors"]) + (not cp["csp_header"])
    if "default_theme" in report:
        bad["default_theme"] = not report["default_theme"]["pass"]
        print("default theme", report["default_theme"])
    report["pass"] = not any(bad.values())
    (out / "check-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for k, v in report["viewports"].items():
        print(k, "overflow", v["overflow_px"], "axe", len(v["axe_violations"]), [x["id"] for x in v["axe_violations"]], "small", len(v["small_targets"]), v["small_targets"][:4], "checked", v["targets_checked"], "exempt", v["inline_text_links_exempt"], "errors", v["page_errors"][:3], "rail", v["rail_clipped"], "fonts", v["fonts_loaded"])
    print("csp pass", "header" if cp["csp_header"] else "NO CSP HEADER", "errors", cp["errors"][:3], "fonts", cp["fonts_loaded"])
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
