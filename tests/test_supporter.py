"""The supporter licence: symbolic, offline, and it unlocks nothing."""
import ast
import base64
import json
import threading
import time
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shi_agent import supporter
from shi_agent.cli import main
from shi_agent.console import Console
from shi_agent.genesis import genesis

PKG = Path(supporter.__file__).parent
KID = "test-kid"


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@pytest.fixture
def key(monkeypatch):
    """A throwaway signing key, trusted for the test only. The real one lives in Saluca's vault."""
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setattr(supporter, "TRUSTED_KEYS", {KID: b64(pub)})
    return k


@pytest.fixture(autouse=True)
def licence_file(tmp_path, monkeypatch):
    p = tmp_path / "person" / ".shi-agent" / "supporter.jwt"
    monkeypatch.setenv("SHI_AGENT_SUPPORTER_FILE", str(p))
    return p


def mint(k, *, kid=KID, alg="EdDSA", days=365, iat=None, **over) -> str:
    """Built here, independently of supporter.check, the way the issuer builds it."""
    iat = int(time.time()) - 60 if iat is None else iat
    claims = {"iss": "saluca-labs", "product": "shi-agent", "kind": "supporter", "sub": "sup_abc",
              "name": "Ada", "iat": iat, "exp": iat + days * 86400}
    claims.update(over)
    head = b64(json.dumps({"alg": alg, "typ": "JWT", "kid": kid}).encode())
    body = b64(json.dumps(claims).encode())
    return f"{head}.{body}.{b64(k.sign(f'{head}.{body}'.encode()))}"


def test_a_licence_it_signed_shows_as_supporter(key):
    st = supporter.check(mint(key))
    assert st.state == "supporter" and st.name == "Ada" and st.until


def test_after_its_term_it_says_ended_not_invalid(key):
    st = supporter.check(mint(key, iat=int(time.time()) - 400 * 86400))
    assert st.state == "ended"


@pytest.mark.parametrize("change", ["claims", "signature", "unknown_kid", "alg", "product", "kind", "no_term"])
def test_a_changed_or_foreign_licence_is_not_valid(key, change):
    if change == "claims":
        h, c, s = mint(key).split(".")
        claims = json.loads(base64.urlsafe_b64decode(c + "=="))
        claims["exp"] += 10 * 365 * 86400
        tok = ".".join([h, b64(json.dumps(claims).encode()), s])
    elif change == "signature":
        tok = mint(Ed25519PrivateKey.generate())  # right kid, wrong key: a forgery
    elif change == "unknown_kid":
        tok = mint(key, kid="someone-else")
    elif change == "alg":
        tok = mint(key, alg="none")
    elif change == "product":
        tok = mint(key, product="asphodel")
    elif change == "kind":
        tok = mint(key, kind="support")  # a SUPPORT licence is a different thing and never reads as supporter
    else:
        tok = mint(key, exp=1, iat=2)
    assert supporter.check(tok).state == "not_valid"


@pytest.mark.parametrize("junk", ["", "   ", "abc", "a.b.c", "x" * 5000])
def test_junk_never_raises(junk):
    assert supporter.check(junk).state in ("none", "not_valid")


def test_add_installs_only_a_valid_licence(key, tmp_path, licence_file):
    bad = tmp_path / "bad.jwt"
    bad.write_text(mint(Ed25519PrivateKey.generate()))
    with pytest.raises(ValueError, match="not installed"):
        supporter.add(bad)
    assert not licence_file.exists()
    good = tmp_path / "good.jwt"
    good.write_text(mint(key))
    assert supporter.add(good).state == "supporter"
    assert supporter.status().state == "supporter"
    assert supporter.remove() and supporter.status().state == "none"


def test_cli_add_show_remove(key, tmp_path, capsys):
    f = tmp_path / "lic.jwt"
    f.write_text(mint(key))
    main(["supporter", "add", str(f)])
    assert json.loads(capsys.readouterr().out)["state"] == "supporter"
    main(["supporter", "show"])
    out = json.loads(capsys.readouterr().out)
    assert out["state"] == "supporter" and out["unlocks"].startswith("nothing")
    main(["supporter", "remove"])
    assert json.loads(capsys.readouterr().out) == {"removed": True}


def test_it_unlocks_nothing():
    """Only the console's sidebar and the `supporter` command may read the licence. Nothing else may branch on it."""
    readers = set()
    for path in PKG.rglob("*.py"):
        if path.name == "supporter.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.ImportFrom):
                names = [a.name for a in node.names] + [node.module or ""]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            if any(n == "supporter" or n.endswith(".supporter") for n in names):
                readers.add(path.name)
    assert readers == {"console.py", "cli.py"}, readers
    cons = (PKG / "console.py").read_text(encoding="utf-8")
    assert cons.count("supporter.") == 1 and "supporter.sidebar_html(esc)" in cons


def test_it_never_touches_a_network():
    tree = ast.parse((PKG / "supporter.py").read_text(encoding="utf-8"))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert not imported & {"httpx", "urllib", "socket", "http", "requests", "ssl"}


def test_it_never_says_support_licence():
    """A supporter licence is not a support licence. No text a person sees may call it one."""
    shown = []
    for name in ("supporter.py", "cli.py"):
        tree = ast.parse((PKG / name).read_text(encoding="utf-8"))
        doc = ast.get_docstring(tree, clean=False)  # the module docstring explains the difference, on purpose
        shown += [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                  and n.value != doc]
    assert shown and not [v for v in shown if "support licen" in v.lower()]


def test_the_pinned_key_is_a_real_ed25519_public_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    assert supporter.TRUSTED_KEYS
    for kid, pub in supporter.TRUSTED_KEYS.items():
        Ed25519PublicKey.from_public_bytes(supporter._unb64(pub))


@pytest.fixture
def console(tmp_path):
    c = {"name": "watched", "dri": "Test DRI", "mode": "observe", "principles": ["Be brief."],
         "models": [{"name": "writer", "base_url": "stub://", "model": "w", "role": "reply"},
                    {"name": "reviewer", "base_url": "stub://", "model": "r", "role": "review"}]}
    (tmp_path / "c.yaml").write_text(yaml.safe_dump(c))
    genesis(tmp_path / "home", tmp_path / "c.yaml", "a passphrase long enough")
    s = Console(tmp_path / "home", port=0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


def page(srv) -> str:
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    c.request("GET", "/", headers={"Host": f"127.0.0.1:{srv.port}", "Cookie": f"{srv.cookie}={srv.token}"})
    r = c.getresponse()
    body = r.read().decode()
    c.close()
    assert r.status == 200
    return body


def test_console_says_nothing_without_a_licence_and_thanks_with_one(key, console, licence_file):
    assert 'class="supporter"' not in page(console)
    licence_file.parent.mkdir(parents=True)
    licence_file.write_text(mint(key, name="<b>Ada</b>"))
    body = page(console)
    assert "Supporter until" in body and "&lt;b&gt;Ada&lt;/b&gt;" in body and "<b>Ada</b>" not in body
    licence_file.write_text(mint(Ed25519PrivateKey.generate()))
    assert "not valid" in page(console)
