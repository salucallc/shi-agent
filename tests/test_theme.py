"""Light, dark or the system's: switched without a script, kept on this computer, readable in both."""
import re
from pathlib import Path

import pytest

from shi_agent import theme
from shi_agent.console import HEADERS

from test_app import app, call, stub  # noqa: F401 - fixtures
from test_console import home, req, srv  # noqa: F401 - fixtures

STATIC = Path(__file__).resolve().parent.parent / "shi_agent" / "static"


def with_theme(srv, path, choice):
    return req(srv, path, headers={"Cookie": f"{srv.cookie}={srv.token}; shi-theme={choice}"})


def test_console_switch_sets_a_cookie_and_returns_you(srv):
    st, h, _ = req(srv, "/theme?to=dark&back=/turns")
    assert st == 303 and h["Location"] == "/turns"
    assert h["Set-Cookie"].startswith("shi-theme=dark;") and "SameSite=Strict" in h["Set-Cookie"]
    st, h, _ = req(srv, "/theme?to=system&back=/")
    assert "Max-Age=0" in h["Set-Cookie"]


@pytest.mark.parametrize("back", ["//evil.example/x", "https://evil.example/", "evil", "/\\evil.example"])
def test_switch_never_sends_you_off_this_server(srv, back):
    st, h, _ = req(srv, f"/theme?to=light&back={back}")
    assert st == 303 and h["Location"] == "/"


def test_unknown_theme_is_refused_and_the_switch_needs_the_console_link(srv):
    assert req(srv, "/theme?to=neon&back=/")[0] == 400
    assert req(srv, "/theme?to=dark&back=/", cookie=False)[0] == 401


def test_choice_is_written_into_every_page(srv):
    _, _, page = with_theme(srv, "/memory", "dark")
    page = page.decode()
    assert '<html lang="en" data-theme="dark">' in page and 'content="dark"' in page
    assert '<strong aria-current="true">Dark</strong>' in page and 'href="/theme?to=light&amp;back=/memory"' in page
    _, _, page = req(srv, "/memory")
    page = page.decode()
    assert "data-theme" not in page and 'content="light dark"' in page
    assert '<strong aria-current="true">System</strong>' in page
    assert theme.MARK not in page


def test_console_still_runs_no_script(srv):
    st, h, page = with_theme(srv, "/", "dark")
    assert "script-src" not in h["Content-Security-Policy"] and b"<script" not in page
    assert h["Content-Security-Policy"] == HEADERS["Content-Security-Policy"]
    assert req(srv, "/static/theme-dark.css")[0] == 200


def test_app_pages_carry_the_switch_too(app):
    st, h, page = call(app, "/setup")
    assert st == 200 and '<p class="theme-switch">' in page and "/static/theme-dark.css" in page


def _lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _cr(a, b):
    la, lb = sorted([_lum(a), _lum(b)], reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _tokens(css, selector):
    block = css.split(selector, 1)[1].split("}", 1)[0]
    return dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6})", block))


def test_dark_tokens_read_and_match_the_palette():
    dark = _tokens((STATIC / "theme-dark.css").read_text(encoding="utf-8"), ':root[data-theme="dark"]')
    palette = _tokens((STATIC / "saluca-palette.css").read_text(encoding="utf-8"), ":root")
    assert set(dark) <= set(palette), "a dark token must override an existing palette token"
    grounds = [dark["paper"], dark["panel"], dark["surface"]]
    for t in ("ink", "ink-soft", "muted", "accent", "accent-hover", "grant", "deny", "warn", "info", "verd",
              "signal-ink", "seal"):
        assert min(_cr(dark[t], g) for g in grounds) >= 4.5, t
    assert min(_cr(dark["field-border"], g) for g in grounds) >= 3.0
    assert _cr(dark["on-accent"], dark["accent"]) >= 4.5
    for wash, fg in (("accent-wash", "accent"), ("grant-wash", "grant"), ("deny-wash", "deny"),
                     ("warn-wash", "warn"), ("info-wash", "info"), ("verd-wash", "verd"), ("seal-wash", "seal")):
        assert _cr(dark[fg], dark[wash]) >= 4.5 and _cr(dark["ink"], dark[wash]) >= 4.5, wash


def test_system_dark_uses_the_same_values():
    css = (STATIC / "theme-dark.css").read_text(encoding="utf-8")
    assert _tokens(css, ':root[data-theme="dark"]') == _tokens(css, ':root:not([data-theme="light"])')
