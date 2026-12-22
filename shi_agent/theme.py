# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""theme.py - light, dark, or the system's choice, for the app and the console. No script needed.

Cristian, 2026-12-22: "for the agent chat window and interface itself.. it should also have the dark mode light
mode switch". The house UI standard (saluca-suite-deploy docs/UI-STANDARD.md section 2.1) forbids dark mode on
product surfaces because oxblood on near-black measures 1.53 and earlier dark themes swapped in an off-palette
accent. This is a deliberate exception on his word, and it keeps the hue: the dark accent is a lightened tint of
the same oxblood, measured at 7.8 on the dark ground (static/theme-dark.css lists every token's contrast).

The switch is three plain links (System, Light, Dark). `/theme` sets a cookie on this computer and sends you back,
and the server writes the choice into the page. So it works in the read-only console, whose security policy runs
no script at all. With no choice made, the page follows the system setting through a CSS media query.
"""
from __future__ import annotations

from http import cookies
from urllib.parse import quote

COOKIE = "shi-theme"
CHOICES = ("system", "light", "dark")
MARK = "<!--theme-switch-->"
YEAR = 365 * 24 * 3600


def read(cookie_header: str | None) -> str:
    c = cookies.SimpleCookie()
    try:
        c.load(cookie_header or "")
    except cookies.CookieError:
        return "system"
    v = c[COOKIE].value if COOKIE in c else ""
    return v if v in ("light", "dark") else "system"


def safe_back(back: str | None) -> str:
    """Only a path on this same server: never another host, never a scheme."""
    b = (back or "/").strip()
    if not b.startswith("/") or b.startswith("//") or "\\" in b or any(ord(ch) < 32 for ch in b):
        return "/"
    return b


def set_cookie(choice: str) -> str:
    if choice not in CHOICES:
        raise ValueError(f"theme must be one of {CHOICES}")
    if choice == "system":
        return f"{COOKIE}=; Path=/; SameSite=Strict; Max-Age=0"
    return f"{COOKIE}={choice}; Path=/; SameSite=Strict; Max-Age={YEAR}"


def switch_html(current: str, back: str) -> str:
    b = quote(safe_back(back), safe="/?=&")
    items = []
    for ch in CHOICES:
        label = ch.capitalize()
        if ch == current:
            items.append(f'<strong aria-current="true">{label}</strong>')
        else:
            items.append(f'<a href="/theme?to={ch}&amp;back={b}">{label}</a>')
    return '<p class="theme-switch"><span>Theme</span> ' + " ".join(items) + "</p>"


def apply(html: str, current: str, back: str) -> str:
    """Write the choice into a page: the html attribute, the color-scheme hint, and the switch."""
    if current in ("light", "dark"):
        html = html.replace('<html lang="en">', f'<html lang="en" data-theme="{current}">', 1)
        scheme = current
    else:
        scheme = "light dark"
    html = html.replace('<meta name="color-scheme" content="light">', f'<meta name="color-scheme" content="{scheme}">', 1)
    return html.replace(MARK, switch_html(current, back), 1)
