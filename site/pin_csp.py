"""Pin the page's inline script hashes into the Worker's CSP (site/src/index.js).

Run after editing any inline <script> in public/index.html; check_site.py then confirms they match.
Usage: python site/pin_csp.py
"""
import base64
import hashlib
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
page = (HERE / "public" / "index.html").read_text(encoding="utf-8")
hashes = ["'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'"
          for s in re.findall(r"<script>(.*?)</script>", page, re.S | re.I)]
js_path = HERE / "src" / "index.js"
js = js_path.read_text(encoding="utf-8")
new, n = re.subn(r"script-src (?:'sha256-[^']+' )*", "script-src " + "".join(h + " " for h in hashes), js, count=1)
if n != 1:
    raise SystemExit("no script-src in src/index.js")
js_path.write_text(new, encoding="utf-8", newline="\n")
print(len(hashes), "script hashes pinned")
