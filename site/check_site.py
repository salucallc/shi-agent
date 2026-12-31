"""Check site/ before a deploy of shi.saluca.com. Exit 0 only when every check passes.

- the Worker's CSP pins exactly the page's inline scripts (sha256), so an edited script cannot
  ship blocked; the only outside script it allows is Cloudflare Web Analytics;
- every image the page names exists, and no file in public/ goes unused;
- charset meta, absolute og:image and canonical on shi.saluca.com;
- the crawl files: robots.txt names the sitemap, every sitemap URL is served from public/, llms.txt is the
  repository's own, the IndexNow key file holds its own name, and the JSON-LD parses, is free, and names the
  version in pyproject.toml (so a release that forgets the page fails here);
- no file in public/ that nothing accounts for;
- every "Saluca Prints" link goes to the press itself, https://prints.saluca.com;
- dark by default: <html data-theme="dark"> and a boot script that only honours a saved choice;
- self-hosted fonts: every font the page names is in public/fonts/, every font there is named, each
  family carries its SIL OFL licence in public/fonts/licenses/, and the CSP lets the page load them;
- no em or en dashes in any served text.

Usage: python site/check_site.py   (from anywhere)
"""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PUBLIC = HERE / "public"


ROOT_FILES = {"index.html", "robots.txt", "sitemap.xml", "llms.txt"}


def crawl_problems(page: str) -> list:
    out = []
    robots = (PUBLIC / "robots.txt").read_text(encoding="utf-8") if (PUBLIC / "robots.txt").is_file() else ""
    if "Sitemap: https://shi.saluca.com/sitemap.xml" not in robots.splitlines():
        out.append("robots.txt does not name https://shi.saluca.com/sitemap.xml")
    try:
        sitemap = (PUBLIC / "sitemap.xml").read_text(encoding="utf-8")
    except OSError as exc:
        return out + [f"sitemap.xml unreadable: {exc}"]
    # Our own small file, so a pattern is enough; it avoids an XML parser altogether.
    if 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"' not in sitemap:
        out.append("sitemap.xml lacks the sitemaps.org namespace")
    locs = re.findall(r"<loc>([^<]+)</loc>", sitemap)
    if "https://shi.saluca.com/" not in locs:
        out.append("sitemap.xml lacks the home page")
    for loc in locs:
        rel = loc.removeprefix("https://shi.saluca.com/") if loc.startswith("https://shi.saluca.com/") else None
        if rel is None or not (PUBLIC / (rel or "index.html")).is_file():
            out.append(f"sitemap URL is not served from public/: {loc}")
    repo_llms = HERE.parent / "llms.txt"
    if not (PUBLIC / "llms.txt").is_file() or (PUBLIC / "llms.txt").read_bytes() != repo_llms.read_bytes():
        out.append("public/llms.txt differs from the repository's llms.txt; copy it again")
    keys = [f for f in PUBLIC.glob("*.txt") if re.fullmatch(r"[0-9a-f]{32}", f.stem)]
    if len(keys) != 1 or keys[0].read_text(encoding="utf-8").strip() != keys[0].stem:
        out.append("need exactly one IndexNow key file whose content is its own name")
    lds = re.findall(r'<script type="application/ld\+json">(.*?)</script>', page, re.S)
    try:
        ld = json.loads(lds[0]) if len(lds) == 1 else None
    except ValueError:
        ld = None
    version = re.search(r'^version = "([^"]+)"', (HERE.parent / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    if not ld:
        out.append("the page needs exactly one JSON-LD block that parses")
    else:
        if ld.get("@type") != "SoftwareApplication" or ld.get("url") != "https://shi.saluca.com/":
            out.append("JSON-LD is not the SoftwareApplication for https://shi.saluca.com/")
        if (ld.get("offers") or {}).get("price") != "0":
            out.append("JSON-LD offer is not free")
        if not version or ld.get("softwareVersion") != version.group(1):
            out.append(f"JSON-LD softwareVersion {ld.get('softwareVersion')!r} is not pyproject's "
                       f"{version.group(1) if version else None!r}")
    known = ROOT_FILES | {k.name for k in keys} | {"img", "fonts"}
    for f in PUBLIC.iterdir():
        if f.name not in known:
            out.append(f"unaccounted file public/{f.name}")
    return out


def theme_problems(page: str) -> list:
    """Dark is the default (Cristian, 2026-12-31: "default to dark mode"): a visitor with no saved
    choice gets dark whatever the OS prefers, and the markup is dark before any script runs."""
    out = []
    if not re.search(r'<html[^>]*\sdata-theme="dark"', page):
        out.append('<html> lacks data-theme="dark", so the page can paint light before the boot script runs')
    boot = next((s for s in re.findall(r"<script>(.*?)</script>", page, re.S | re.I) if "shi-theme" in s and "getItem" in s), "")
    if not boot:
        out.append("no boot script reads the saved shi-theme")
    elif "prefers-color-scheme" in boot or '"light"' not in boot:
        out.append("the boot script follows the OS setting or cannot honour a saved light choice; dark must be the default")
    return out


def font_problems(page: str, csp: str) -> list:
    out = []
    fonts = PUBLIC / "fonts"
    named = set(re.findall(r"""url\(["']?(?:/)?(fonts/[^"')]+\.woff2)["']?\)""", page))
    have = {f"fonts/{f.name}" for f in fonts.glob("*.woff2")} if fonts.is_dir() else set()
    for rel in sorted(named - have):
        out.append(f"missing {rel}")
    for rel in sorted(have - named):
        out.append(f"unused file public/{rel}")
    if have:
        if "font-src 'self'" not in csp:
            out.append("the CSP has no font-src 'self', so the self-hosted fonts would be blocked")
        lic = fonts / "licenses"
        for fam in sorted({re.sub(r"-latin-.*$", "", Path(r).name) for r in have}):
            f = lic / f"{fam}-OFL.txt"
            if not f.is_file() or "SIL Open Font License" not in f.read_text(encoding="utf-8"):
                out.append(f"font family {fam} lacks its OFL licence at public/fonts/licenses/{fam}-OFL.txt")
        extra = [x for x in fonts.iterdir() if x.name != "licenses" and x.suffix != ".woff2"]
        out += [f"unaccounted file public/fonts/{x.name}" for x in extra]
    return out


def problems():
    out = []
    page = (PUBLIC / "index.html").read_text(encoding="utf-8")
    worker = (HERE / "src" / "index.js").read_text(encoding="utf-8")

    scripts = re.findall(r"<script>(.*?)</script>", page, re.S | re.I)
    want = {"sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() for s in scripts}
    csp = re.search(r'const CSP = "([^"]+)"', worker)
    if not csp:
        return ["src/index.js has no CSP constant"]
    have = set(re.findall(r"'(sha256-[A-Za-z0-9+/=]+)'", csp.group(1)))
    if want != have:
        out.append(f"CSP script hashes do not match the page: missing {sorted(want - have)}, stale {sorted(have - want)}")
    if re.search(r"<script[^>]+src=", page):
        out.append("the page loads a script from elsewhere")
    allowed = {"https://static.cloudflareinsights.com"}
    hosts = set(re.findall(r"https://[^ ;']+", csp.group(1).split("script-src", 1)[1].split(";", 1)[0]))
    if hosts != allowed:
        out.append(f"script-src may load from {sorted(hosts)}; only {sorted(allowed)} (Cloudflare Web Analytics) is allowed")

    named = set(re.findall(r"""(?:src|href|content)=["'](?:https://shi\.saluca\.com/)?(img/[^"']+)["']""", page))
    for rel in sorted(named):
        if not (PUBLIC / rel).is_file():
            out.append(f"missing {rel}")
    for f in sorted((PUBLIC / "img").iterdir()):
        if f"img/{f.name}" not in named:
            out.append(f"unused file public/img/{f.name}")

    for needle in ['<meta charset="utf-8">', 'property="og:image" content="https://shi.saluca.com/',
                   '<link rel="canonical" href="https://shi.saluca.com/">']:
        if needle not in page:
            out.append(f"page lacks {needle}")

    prints = re.findall(r'<a [^>]*href="([^"]+)"[^>]*>\s*Saluca Prints\s*</a>', page)
    if not prints:
        out.append("the page has no Saluca Prints link")
    for href in prints:
        if href != "https://prints.saluca.com":
            out.append(f"a Saluca Prints link goes to {href}, not https://prints.saluca.com")

    out += theme_problems(page)
    out += font_problems(page, csp.group(1))
    out += crawl_problems(page)

    texts = [f for f in PUBLIC.iterdir() if f.suffix in (".html", ".txt", ".xml")]
    for f in texts + [HERE / "src" / "index.js", HERE / "wrangler.toml", Path(__file__)]:
        text = f.read_text(encoding="utf-8")
        if "\u2014" in text or "\u2013" in text:
            out.append(f"dash in {f.name}")
    return out


if __name__ == "__main__":
    found = problems()
    for p in found:
        print("FAIL", p)
    print("site checks:", "FAIL" if found else "pass")
    sys.exit(1 if found else 0)
