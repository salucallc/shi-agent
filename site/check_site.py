"""Check site/ before a deploy of shi.saluca.com. Exit 0 only when every check passes.

- the Worker's CSP pins exactly the page's inline scripts (sha256), so an edited script cannot
  ship blocked; the only outside script it allows is Cloudflare Web Analytics;
- every image the page names exists, and no file in public/ goes unused;
- charset meta, absolute og:image and canonical on shi.saluca.com;
- no em or en dashes in any served text.

Usage: python site/check_site.py   (from anywhere)
"""
import base64
import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PUBLIC = HERE / "public"


def problems():
    out = []
    page = (PUBLIC / "index.html").read_text(encoding="utf-8")
    worker = (HERE / "src" / "index.js").read_text(encoding="utf-8")

    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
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

    for f in [PUBLIC / "index.html", HERE / "src" / "index.js", HERE / "wrangler.toml", Path(__file__)]:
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
