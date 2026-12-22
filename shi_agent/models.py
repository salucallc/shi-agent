# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""models.py - the engine is rented and replaceable; the entity is not the model.

Any OpenAI-compatible /chat/completions endpoint, tried in the configured order. A key is named by the
environment variable that holds it (api_key_env), never written into the charter.

A model entry:
  {name, base_url, model, api_key_env?, role?: "reply" | "review" | "both" (default both),
   max_tokens?, temperature?}

base_url "stub://" routes to STUB, a callable used by the tests and by `--dry-run`.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit
import time
from dataclasses import dataclass

import httpx

STUB = None  # tests set this: fn(model_entry, messages) -> str


class AllModelsFailed(RuntimeError):
    pass


@dataclass
class Answer:
    text: str
    model: str
    tried: list
    ms: int = 0                 # wall time of the call that answered
    usage: dict | None = None   # token counts as the endpoint reported them; None if it did not


def _call(entry: dict, messages: list[dict], timeout: float) -> str:
    return _call_full(entry, messages, timeout)[0]


LOOPBACK = {"127.0.0.1", "localhost", "::1"}
# Variables a model key must never be read from: shi-agent's own, and well-known cloud and code-host
# credentials. A charter or a settings form naming one would send it, as a Bearer token, to the model host.
DENIED_KEY_VARS = {"GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITLAB_TOKEN", "NPM_TOKEN",
                   "PYPI_TOKEN", "TWINE_PASSWORD", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY",
                   "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_SECRET", "DOCKER_PASSWORD",
                   "SSH_AUTH_SOCK", "VAULT_TOKEN", "KUBECONFIG", "DATABASE_URL"}
DENIED_KEY_PREFIXES = ("SHI_AGENT_", "AWS_", "ARM_", "GCP_", "GCLOUD_")


def endpoint_problem(entry: dict) -> str | None:
    """None if this model entry may be called, else why not. Checked before every call, so no
    path (a turn, a review, the app's "Check the models") can send a key where it should not go."""
    url = str(entry.get("base_url") or "")
    if url.startswith("stub://"):
        return None
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return f"model {entry.get('name')}: the address must start with http:// or https://"
    if u.username or u.password:
        return f"model {entry.get('name')}: put no user name or password in the address; use a key variable"
    env = entry.get("api_key_env")
    if env:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env):
            return f"model {entry.get('name')}: the key variable must be a variable NAME"
        if env.upper() in DENIED_KEY_VARS or env.upper().startswith(DENIED_KEY_PREFIXES):
            return f"model {entry.get('name')}: {env} holds another credential, not a model key"
        if u.scheme != "https" and u.hostname not in LOOPBACK:
            return (f"model {entry.get('name')}: a key is only sent over https (or to this computer); "
                    "this address is http")
    return None


def _call_full(entry: dict, messages: list[dict], timeout: float) -> tuple[str, dict | None]:
    why = endpoint_problem(entry)
    if why:
        raise ValueError(why)
    if entry["base_url"].startswith("stub://"):
        if STUB is None:
            raise RuntimeError("stub model configured but no stub responder is set")
        return STUB(entry, messages), None
    headers = {"Content-Type": "application/json"}
    env = entry.get("api_key_env")
    if env:
        val = os.environ.get(env)
        if not val:
            raise RuntimeError(f"environment variable {env} is not set")
        headers["Authorization"] = f"Bearer {val}"
    body = {"model": entry["model"], "messages": messages,
            "max_tokens": int(entry.get("max_tokens") or WRITE_MAX_TOKENS)}
    if "temperature" in entry:
        body["temperature"] = entry["temperature"]
    url = entry["base_url"].rstrip("/") + "/chat/completions"
    r = httpx.post(url, json=body, headers=headers, timeout=timeout)
    r.raise_for_status()
    data = r.json()
    choice = data["choices"][0]
    content = (choice.get("message") or {}).get("content")
    if not content:
        raise RuntimeError(f"empty answer (finish_reason {choice.get('finish_reason')})")
    u = data.get("usage") or {}
    usage = {k: u[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens") if isinstance(u.get(k), int)}
    return content, (usage or None)


def ask(entries: list[dict], messages: list[dict], timeout: float = 180.0) -> Answer:
    tried = []
    for e in entries:
        t0 = time.perf_counter()
        try:
            text, usage = _call_full(e, messages, timeout)
            return Answer(text, e["name"], tried, int((time.perf_counter() - t0) * 1000), usage)
        except Exception as exc:  # fall down the list, but keep what happened
            tried.append({"model": e["name"], "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                          "ms": int((time.perf_counter() - t0) * 1000)})
    raise AllModelsFailed(tried)


def reply_models(models: list[dict]) -> list[dict]:
    return [m for m in models if m.get("role", "both") in ("reply", "both")]


WRITE_MAX_TOKENS = 2048
REVIEW_MAX_TOKENS = 16384   # a reasoning reviewer thinks before it answers; 2048 and even 8192 ran out
REVIEW_ENV = "SHI_AGENT_REVIEW_MAX_TOKENS"
TOKENS_MIN, TOKENS_MAX = 256, 262144


def parse_tokens(raw, where: str) -> int:
    """A token limit, or a refusal. An unreadable value never falls back to a default."""
    try:
        n = int(str(raw).strip())
    except ValueError:
        raise ValueError(f"{where}: {raw!r} is not a whole number of tokens") from None
    if not TOKENS_MIN <= n <= TOKENS_MAX:
        raise ValueError(f"{where}: {n} is outside {TOKENS_MIN} to {TOKENS_MAX} tokens")
    return n


def review_tokens(entry: dict) -> tuple[int, str]:
    """The answer-token limit a reviewer runs with, and where it came from: the model's own setting,
    then the environment, then the built-in default."""
    if entry.get("max_tokens") not in (None, ""):
        return parse_tokens(entry["max_tokens"], f"model {entry.get('name')} max_tokens"), "set on the model"
    env = os.environ.get(REVIEW_ENV, "").strip()
    if env:
        return parse_tokens(env, REVIEW_ENV), f"environment ({REVIEW_ENV})"
    return REVIEW_MAX_TOKENS, "built-in default"


def review_models(models: list[dict], replied_with: str) -> tuple[list[dict], bool]:
    """Reviewers, preferring a model other than the one that wrote the draft (a verifier should not be
    the thing that produced the work). Returns (ordered list, independent?). Each carries the token limit
    it reviews with (see review_tokens)."""
    pool = [dict(m, max_tokens=review_tokens(m)[0]) for m in models if m.get("role", "both") in ("review", "both")]
    other = [m for m in pool if m["name"] != replied_with]
    same = [m for m in pool if m["name"] == replied_with]
    return other + same, bool(other)
