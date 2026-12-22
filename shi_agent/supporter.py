"""The supporter licence: a symbolic, optional licence that unlocks nothing.

shi-agent is free to use. The standards and protocols it speaks (SHI's core twelve, NHE, HCTP) are open. A person who
wants to back the work can buy a supporter licence, US$20 a year, from Saluca Labs. What it buys, in Cristian's words,
is support "to ensure i can keep the code up to date and the work open", instead of taking venture money.

A SUPPORTER licence is not a SUPPORT licence. It carries no support service, no priority and no feature. A separate
support licence, for actual support, may exist later; this module never reads one and never says "support licence".

What this module guarantees, and the tests check:

* It unlocks nothing. No code path in shi-agent reads `status()` to decide whether to do something. The only reader is
  the console, which shows a line of thanks.
* It never talks to a network. A licence is checked offline against the public keys pinned below.
* A missing, expired, damaged or forged licence changes nothing about what shi-agent does. A forged or damaged one is
  reported as not valid, so the person who installed it can tell, and is otherwise ignored.
* It is stored outside any entity's home, at ~/.shi-agent/supporter.jwt, because it belongs to the person, not to an
  entity, and an entity's record must not carry the buyer's name.

The licence is a compact JWT (the same shape as Saluca's other product licences), signed EdDSA (Ed25519):

    header  {"alg": "EdDSA", "typ": "JWT", "kid": "<key id>"}
    claims  {"iss": "saluca-labs", "product": "shi-agent", "kind": "supporter",
             "sub": "<opaque id>", "name": "<optional display name>", "iat": <unix>, "exp": <unix>}
"""
from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ISSUER = "saluca-labs"
PRODUCT = "shi-agent"
KIND = "supporter"

# Public halves only. The private key that signs supporter licences signs nothing else, so a leak of it could fake a
# line of thanks and nothing more. A rotation adds a key here; an old key stays so the licences it signed still show.
TRUSTED_KEYS = {
    "shi-supporter-2026-1": "65ShwSuSos9XnCFNaqBRecHBluQwz7XUNst-VPf_6ko",
}

MAX_LICENCE_BYTES = 4096


def licence_path() -> Path:
    env = os.environ.get("SHI_AGENT_SUPPORTER_FILE")
    return Path(env) if env else Path.home() / ".shi-agent" / "supporter.jwt"


@dataclass(frozen=True)
class Status:
    state: str            # "supporter", "ended", "none" or "not_valid"
    until: str = ""       # ISO date the licence runs to, when known
    name: str = ""        # the display name the buyer chose, if any
    reason: str = ""      # why a licence is not valid

    def as_dict(self) -> dict:
        return {"state": self.state, "until": self.until, "name": self.name, "reason": self.reason}


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _date(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat()


def check(token: str, *, now: float | None = None, keys: dict | None = None) -> Status:
    """Check one licence offline. Never raises on bad input: a bad licence is a Status, not an error."""
    keys = TRUSTED_KEYS if keys is None else keys
    token = (token or "").strip()
    if not token:
        return Status("none")
    if len(token) > MAX_LICENCE_BYTES:
        return Status("not_valid", reason="the licence file is too large to be a supporter licence")
    parts = token.split(".")
    if len(parts) != 3:
        return Status("not_valid", reason="not a licence (expected three dot-separated parts)")
    try:
        header, claims = json.loads(_unb64(parts[0])), json.loads(_unb64(parts[1]))
        sig = _unb64(parts[2])
    except Exception:  # noqa: BLE001
        return Status("not_valid", reason="the licence could not be decoded")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return Status("not_valid", reason="the licence could not be decoded")
    if header.get("alg") != "EdDSA":
        return Status("not_valid", reason="the licence is not signed with Ed25519")
    pub = keys.get(header.get("kid"))
    if not pub:
        return Status("not_valid", reason=f"the licence was signed by a key this version does not know "
                                          f"({header.get('kid')!r})")
    try:
        Ed25519PublicKey.from_public_bytes(_unb64(pub)).verify(sig, (parts[0] + "." + parts[1]).encode("ascii"))
    except (InvalidSignature, ValueError):
        return Status("not_valid", reason="the signature does not match: the licence was changed or not issued "
                                          "by Saluca Labs")
    if (claims.get("iss"), claims.get("product"), claims.get("kind")) != (ISSUER, PRODUCT, KIND):
        return Status("not_valid", reason="this is not a shi-agent supporter licence")
    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, int) or not isinstance(iat, int) or exp <= iat:
        return Status("not_valid", reason="the licence has no valid term")
    name = claims.get("name") if isinstance(claims.get("name"), str) else ""
    name = "".join(ch for ch in name if ch.isprintable())[:80]
    current = time.time() if now is None else now
    return Status("supporter" if current < exp else "ended", until=_date(exp), name=name)


def status(*, now: float | None = None) -> Status:
    p = licence_path()
    try:
        if not p.is_file():
            return Status("none")
        if p.stat().st_size > MAX_LICENCE_BYTES:
            return Status("not_valid", reason="the licence file is too large to be a supporter licence")
        return check(p.read_text(encoding="utf-8", errors="replace"), now=now)
    except OSError as exc:
        return Status("not_valid", reason=f"the licence file could not be read: {exc.strerror or exc}")


def add(source: Path, *, now: float | None = None) -> Status:
    """Install a licence. Refuses one that is not valid, so the file on disk is always one that checks."""
    source = Path(source)
    if source.stat().st_size > MAX_LICENCE_BYTES:
        raise ValueError("that file is too large to be a supporter licence")
    token = source.read_text(encoding="utf-8", errors="replace").strip()
    st = check(token, now=now)
    if st.state == "not_valid":
        raise ValueError(f"not installed: {st.reason}")
    if st.state == "none":
        raise ValueError("not installed: the file is empty")
    dest = licence_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".tmp")
    tmp.write_text(token + "\n", encoding="utf-8")
    os.replace(tmp, dest)
    return st


def remove() -> bool:
    p = licence_path()
    if p.is_file():
        p.unlink()
        return True
    return False


def sidebar_html(esc) -> str:
    """The console's one line about the licence. Empty when there is none: shi-agent never asks for money."""
    st = status()
    who = f" {esc(st.name)}," if st.name else ""
    if st.state == "supporter":
        return (f'<p class="supporter">Supporter until {esc(st.until)}.{who} thank you for keeping this work '
                f'open.</p>')
    if st.state == "ended":
        return f'<p class="supporter">Supported this project until {esc(st.until)}.{who} thank you.</p>'
    if st.state == "not_valid":
        return '<p class="supporter">The supporter licence installed here is not valid (<code>shi-agent supporter show</code>).</p>'
    return ""
