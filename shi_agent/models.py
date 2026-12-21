# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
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


def _call(entry: dict, messages: list[dict], timeout: float) -> str:
    if entry["base_url"].startswith("stub://"):
        if STUB is None:
            raise RuntimeError("stub model configured but no stub responder is set")
        return STUB(entry, messages)
    headers = {"Content-Type": "application/json"}
    env = entry.get("api_key_env")
    if env:
        val = os.environ.get(env)
        if not val:
            raise RuntimeError(f"environment variable {env} is not set")
        headers["Authorization"] = f"Bearer {val}"
    body = {"model": entry["model"], "messages": messages,
            "max_tokens": int(entry.get("max_tokens", 2048))}
    if "temperature" in entry:
        body["temperature"] = entry["temperature"]
    url = entry["base_url"].rstrip("/") + "/chat/completions"
    r = httpx.post(url, json=body, headers=headers, timeout=timeout)
    r.raise_for_status()
    choice = r.json()["choices"][0]
    content = (choice.get("message") or {}).get("content")
    if not content:
        raise RuntimeError(f"empty answer (finish_reason {choice.get('finish_reason')})")
    return content


def ask(entries: list[dict], messages: list[dict], timeout: float = 180.0) -> Answer:
    tried = []
    for e in entries:
        try:
            return Answer(_call(e, messages, timeout), e["name"], tried)
        except Exception as exc:  # fall down the list, but keep what happened
            tried.append({"model": e["name"], "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
    raise AllModelsFailed(tried)


def reply_models(models: list[dict]) -> list[dict]:
    return [m for m in models if m.get("role", "both") in ("reply", "both")]


def review_models(models: list[dict], replied_with: str) -> tuple[list[dict], bool]:
    """Reviewers, preferring a model other than the one that wrote the draft (a verifier should not be
    the thing that produced the work). Returns (ordered list, independent?)."""
    pool = [m for m in models if m.get("role", "both") in ("review", "both")]
    other = [m for m in pool if m["name"] != replied_with]
    same = [m for m in pool if m["name"] == replied_with]
    return other + same, bool(other)
