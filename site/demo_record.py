"""Build the small demo record shown in the page's record inspector, with the app's own chain code.

The inspector on shi.saluca.com shows a cited answer, an honest refusal and the blocks they were
written into. Those hashes are not typed by hand: this script writes a four-block chain with
shi_agent.chain.Chain, the same code every entity uses, signed with a published demo key (never a
real entity's key) at fixed timestamps, so anyone can run it and get the same hashes.

The payloads are shortened for the page; a real turn also carries its trace, model names and
both readings in full.

Usage:
  python site/demo_record.py            print the blocks as JSON
  python site/demo_record.py --check    exit 0 only if every hash in public/index.html matches
"""
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from shi_agent.chain import Chain  # noqa: E402

DEMO_SEED = hashlib.sha256(b"shi.saluca.com public demo key, not an entity's key").digest()
START = 1798477200.0  # 2026-12-28 09:00 PT (17:00 UTC), fixed so the hashes are reproducible

SOURCE = ("The Jikji, printed in Korea in 1377, is the oldest surviving book printed with movable "
          "metal type. Woodblock printing in China is centuries older.")
BLOCKS = [
    ("genesis", {"chain_format": 2, "name": "elysium", "note": "demo entity for shi.saluca.com"}),
    ("memory", {"text": SOURCE, "source": "dri", "trust": "dri"}),
    ("turn", {"user": "Was Korea first to print books?",
              "reply": "Korea was first with movable metal type: the Jikji, printed in 1377, is the "
                       "oldest surviving book of its kind [1]. Woodblock printing in China came "
                       "centuries earlier [1].",
              "cites": [1], "reading": {"verdict": "aligned", "findings": []}}),
    ("turn", {"user": "Who printed the first book in Japan?",
              "reply": "I cannot tell from what I have. Nothing in your record covers printing in "
                       "Japan, so I will not guess.",
              "cites": [], "reading": {"verdict": "aligned", "findings": [],
                                       "note": "declined: no source covers the claim"}}),
]


def build() -> list:
    key = Ed25519PrivateKey.from_private_bytes(DEMO_SEED)
    clock = iter(START + 60 * i for i in range(len(BLOCKS)))
    with tempfile.TemporaryDirectory() as d, mock.patch("shi_agent.chain.time.time", lambda: next(clock)):
        chain = Chain(Path(d) / "chain.db")
        out = []
        for kind, payload in BLOCKS:
            b = chain.append(kind, payload, key)
            out.append({"seq": b.seq, "ts": b.ts, "kind": b.kind, "prev": b.prev, "hash": b.hash,
                        "signer": b.signer, "sig": b.sig})
        ok, why = chain.verify(dri_pub=out[0]["signer"])
        chain.close()
    if not ok:
        raise SystemExit(f"demo chain does not verify: {why}")
    return out


def check() -> int:
    page = (HERE / "public" / "index.html").read_text(encoding="utf-8")
    shown = re.findall(r'data-block="(\d+)" data-hash="([0-9a-f]+)"', page)
    if not shown:
        print("FAIL the page shows no demo record hashes")
        return 1
    real = {str(b["seq"]): b["hash"] for b in build()}
    bad = [(s, h) for s, h in shown if not real.get(s, "").startswith(h) or len(h) < 16]
    for s, h in bad:
        print(f"FAIL block {s}: page shows {h[:16]}..., the chain gives {real.get(s, '')[:16]}...")
    print("demo record:", "FAIL" if bad else f"pass ({len(shown)} hashes)")
    return 1 if bad else 0


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(check())
    print(json.dumps(build(), indent=1))
