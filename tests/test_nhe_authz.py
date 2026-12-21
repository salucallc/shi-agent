# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for shi_agent/nhe/authz.py against draft-ruvalcaba-nhe-authz-00.

Expected digests and claims are recomputed here with hashlib, json, base64 and cryptography directly,
never by calling the function under test.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shi_agent.nhe import authz as A
from shi_agent.nhe.common import NHEError

SPEC = Path(__file__).resolve().parent.parent / "specs" / "draft-ruvalcaba-nhe-authz-00.txt"


# --------------------------------------------------------------------------- fixtures and independent helpers

class FakeClock:
    def __init__(self, t=1_800_000_000):
        self.t = t

    def now(self):
        return self.t


class Chan:
    def __init__(self, name, authenticated, ok=True):
        self.name, self.authenticated_delivery, self.ok, self.got = name, authenticated, ok, []

    def deliver(self, prompt):
        self.got.append(prompt)
        if self.ok == "raise":
            raise ConnectionError("down")
        return self.ok


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def indep_digest(params, alg="sha-256"):
    # RFC 8785 for ASCII keys and no floats is sorted keys, no whitespace.
    canon = json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {"sha-256": hashlib.sha256, "sha3-256": hashlib.sha3_256}[alg](canon).hexdigest()


def indep_decode(cred, pub):
    h, p, s = cred.split(".")
    pub.verify(b64d(s), (h + "." + p).encode())
    return json.loads(b64d(h)), json.loads(b64d(p))


ACTION = A.Action("nhe:alfred", "https://bank.example/api/transfers", "transfer.create",
                  {"to": "acct-42", "amount_cents": 1500, "memo": "rent", "tags": ["a", "b"]})


class Env:
    def __init__(self, tmp_path, decision="grant", channels=None, rules=None, ask=None):
        self.clock = FakeClock()
        self.store = A.SQLiteConsumptionStore(tmp_path / "consumed.db")
        self.dri_key = Ed25519PrivateKey.generate()
        self.decision = decision
        self.prompts = []

        def default_ask(prompt):
            self.prompts.append(prompt)
            return None if self.decision is None else (self.decision, self.dri_key)

        self.approver = A.KeyApprover("nhe:dri:cristian", self.dri_key.public_key(), ask or default_ask)
        self.tokens = A.ActionTokens(b"k" * 32, self.store, self.clock)
        self.channels = channels if channels is not None else [Chan("app", True)]
        self.backchannel = A.Backchannel(self.approver, self.channels, self.tokens, self.clock)
        self.issuer_key = Ed25519PrivateKey.generate()
        self.issuer = A.CredentialIssuer("nhe:runtime:1", self.issuer_key, self.clock)
        self.log = []
        rules = rules or {("https://bank.example/api/transfers", "transfer.create"): A.HIGH,
                          ("*", "status.read"): A.LOW,
                          ("https://bank.example/api/accounts", "account.delete"): A.CRITICAL}
        self.policy = A.SensitivityPolicy(rules)
        self.runtime = A.SecurityRuntime(self.policy, self.issuer, self.backchannel, self.log.append)
        self.ep = A.EnforcementPoint({self.issuer.kid: ("nhe:runtime:1", self.issuer_key.public_key())},
                                     self.store, self.clock, log=self.log.append)


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


# --------------------------------------------------------------------------- Section 4 and the draft text

def test_mode_names_are_the_drafts():
    text = SPEC.read_text(encoding="utf-8")
    sec4 = text[text.rindex("4.  Graduated Autonomy"):text.rindex("5.  Backchannel Approval Flow")]
    named = re.findall(r"\*(\w+)\*", sec4)
    assert tuple(named) == A.MODES
    assert "Critical-" in text and A.CRITICAL == "critical"


def test_policy_classifies_and_refuses_unmapped(env):
    assert env.policy.classify(ACTION) == (A.HIGH, A.SUPERVISED)
    assert env.policy.classify(A.Action("nhe:a", "anything", "status.read", {})) == (A.LOW, A.AUTONOMOUS)
    with pytest.raises(NHEError):
        env.policy.assess(A.Action("nhe:a", "x", "unknown.op", {}))


def test_policy_refuses_bad_configuration():
    with pytest.raises(NHEError):
        A.SensitivityPolicy({}, {A.LOW: A.AUTONOMOUS, A.MODERATE: A.AUTONOMOUS, A.HIGH: A.AUTONOMOUS,
                                 A.CRITICAL: A.AUTONOMOUS})
    with pytest.raises(NHEError):
        A.SensitivityPolicy({}, {A.LOW: A.AUTONOMOUS})
    with pytest.raises(NHEError):
        A.SensitivityPolicy({("r", "o"): "medium"})


# --------------------------------------------------------------------------- Section 6 canonical digest

def test_digest_is_rfc8785_and_named_function():
    assert A.parameter_digest(ACTION.parameters) == indep_digest(ACTION.parameters)
    assert A.parameter_digest(ACTION.parameters, "sha3-256") == indep_digest(ACTION.parameters, "sha3-256")
    reordered = dict(reversed(list(ACTION.parameters.items())))
    assert A.parameter_digest(reordered) == A.parameter_digest(ACTION.parameters)
    with pytest.raises(NHEError):
        A.parameter_digest(ACTION.parameters, "md5")
    with pytest.raises(NHEError):
        A.Action("a", "r", "o", {"amount": 1.5})


# --------------------------------------------------------------------------- autonomous and denied

def test_autonomous_issues_bound_credential(env):
    act = A.Action("nhe:alfred", "https://status.example/", "status.read", {"q": "health"})
    d = env.runtime.intercept(act)
    assert d.mode == A.AUTONOMOUS and d.authorized
    header, claims = indep_decode(d.credential, env.issuer_key.public_key())
    assert header == {"alg": "EdDSA", "typ": "nhe-ic+jwt", "kid": env.issuer.kid}
    assert claims["aud"] == act.resource and claims["act"] == {"sub": act.actor}
    assert claims["op"] == act.operation and claims["pdg_alg"] == "sha-256"
    assert claims["pdg"] == indep_digest(act.parameters)
    assert claims["exp"] - claims["iat"] == A.DEFAULT_LIFETIME
    assert "rid" not in claims and "apr" not in claims
    assert env.ep.admit(d.credential, act)["jti"] == claims["jti"]


def test_denied_and_unmapped_are_refused_and_logged(env):
    env.runtime.policy = A.SensitivityPolicy({("r", "o"): A.CRITICAL},
                                             {A.LOW: A.AUTONOMOUS, A.MODERATE: A.SUPERVISED,
                                              A.HIGH: A.SUPERVISED, A.CRITICAL: A.DENIED})
    d = env.runtime.intercept(A.Action("nhe:a", "r", "o", {}))
    assert d.mode == A.DENIED and d.credential is None
    d2 = env.runtime.intercept(A.Action("nhe:a", "r", "other", {}))
    assert d2.mode == A.DENIED and d2.credential is None and d2.sensitivity is None
    assert [e["event"] for e in env.log].count("denied") == 2


# --------------------------------------------------------------------------- Section 5 and 6: supervised, linkage

def test_supervised_grant_digest_linkage(env):
    d = env.runtime.intercept(ACTION)
    assert d.mode == A.SUPERVISED and d.authorized
    prompt = env.prompts[0]
    expected = indep_digest(ACTION.parameters)
    assert f"Parameter digest (sha-256): {expected}" in prompt.binding_message.splitlines()
    assert prompt.auth_req_id in prompt.binding_message
    assert '"transfer.create"' in prompt.binding_message and "acct-42" in prompt.binding_message
    _, claims = indep_decode(d.credential, env.issuer_key.public_key())
    assert claims["pdg"] == expected
    assert claims["rid"] == prompt.auth_req_id and claims["apr"] == "nhe:dri:cristian"
    env.ep.admit(d.credential, ACTION)


def test_binding_message_escapes_spoofing_characters(env):
    act = A.Action("nhe:a", "https://bank.example/api/transfers", "transfer.create",
                   {"to": "acct-\u202e24"})
    env.runtime.intercept(act)
    msg = env.prompts[0].binding_message
    assert "\u202e" not in msg and "\\u202e" in msg


@pytest.mark.parametrize("decision", ["deny", None])
def test_denial_and_timeout_deny(tmp_path, decision):
    e = Env(tmp_path, decision=decision)
    d = e.runtime.intercept(ACTION)
    assert d.mode == A.DENIED and d.credential is None and d.auth_req_id
    assert e.log[-1]["event"] == "denied"


def test_expiry_while_waiting_denies(tmp_path):
    holder = {}

    def slow_ask(prompt):
        holder["env"].clock.t += A.DEFAULT_REQUEST_TTL + 1
        return "grant", holder["env"].dri_key

    e = Env(tmp_path, ask=slow_ask)
    holder["env"] = e
    d = e.runtime.intercept(ACTION)
    assert d.credential is None and "expired" in d.reason


def test_all_channel_delivery_failure_denies(tmp_path):
    e = Env(tmp_path, channels=[Chan("a", True, ok=False), Chan("b", True, ok="raise")])
    d = e.runtime.intercept(ACTION)
    assert d.credential is None and "every channel" in d.reason


def test_one_channel_failing_is_not_fatal(tmp_path):
    e = Env(tmp_path, channels=[Chan("a", True, ok="raise"), Chan("b", True)])
    assert e.runtime.intercept(ACTION).authorized


def test_critical_requires_authenticated_delivery(tmp_path):
    crit = A.Action("nhe:a", "https://bank.example/api/accounts", "account.delete", {"id": "acct-42"})
    sms = Chan("sms", False)
    e = Env(tmp_path, channels=[sms])
    assert e.runtime.intercept(crit).credential is None
    assert e.runtime.intercept(ACTION).authorized          # non-critical over SMS is allowed
    sms2, app = Chan("sms", False), Chan("app", True)
    (tmp_path / "second").mkdir()
    e2 = Env(tmp_path / "second", channels=[sms2, app])
    assert e2.runtime.intercept(crit).authorized
    assert sms2.got == [] and len(app.got) == 1           # critical never routed over the unauthenticated one


# --------------------------------------------------------------------------- Section 5: response binding

def _begin(env, action=ACTION):
    return env.backchannel.begin(action, A.HIGH)


def _respond(env, prompt, **over):
    r = env.approver.decide(prompt)
    return A.ApprovalResponse(**{**r.__dict__, **over}) if over else r


def test_response_must_carry_its_request_id(env):
    p1 = _begin(env)
    p2 = _begin(env, A.Action("nhe:alfred", ACTION.resource, ACTION.operation, {"to": "acct-99"}))
    r2 = _respond(env, p2)
    with pytest.raises(A.Refused):
        env.backchannel.complete(r2, p1.auth_req_id)


def test_token_cannot_approve_a_different_request(env):
    p1 = _begin(env)
    p2 = _begin(env, A.Action("nhe:alfred", ACTION.resource, ACTION.operation, {"to": "acct-99"}))
    r = _respond(env, p2, action_token=p1.action_token)
    with pytest.raises(A.Refused, match="different request"):
        env.backchannel.complete(r, p2.auth_req_id)


def test_forged_or_tampered_token_refused(env):
    p = _begin(env)
    v, body, mac = p.action_token.split(".")
    payload = json.loads(b64d(body))
    payload["exp"] += 10_000
    forged = v + "." + b64e(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()) + "." + mac
    with pytest.raises(A.Refused, match="HMAC"):
        env.backchannel.complete(_respond(env, p, action_token=forged), p.auth_req_id)


def test_token_is_single_use(env):
    p = _begin(env)
    env.tokens.redeem(p.action_token, p.auth_req_id, p.digest)
    with pytest.raises(NHEError, match="already used"):
        env.tokens.redeem(p.action_token, p.auth_req_id, p.digest)


def test_token_expires(env):
    p = _begin(env)
    env.clock.t = p.expires + 1
    with pytest.raises(NHEError, match="expired"):
        env.tokens.redeem(p.action_token, p.auth_req_id, p.digest)


def test_approver_must_authenticate(env):
    p = _begin(env)
    other = Ed25519PrivateKey.generate()
    bad = other.sign(A.approval_statement(p, "grant", "nhe:dri:cristian")).hex()
    with pytest.raises(A.Refused, match="authenticated"):
        env.backchannel.complete(_respond(env, p, proof=bad), p.auth_req_id)
    p2 = _begin(env)
    with pytest.raises(A.Refused, match="authenticated"):
        env.backchannel.complete(_respond(env, p2, approver="nhe:someone-else"), p2.auth_req_id)


def test_issuer_enforces_linkage(env):
    p = _begin(env)
    approval = env.backchannel.complete(_respond(env, p), p.auth_req_id)
    swapped = A.Action(ACTION.actor, ACTION.resource, ACTION.operation, {**ACTION.parameters, "to": "acct-evil"})
    with pytest.raises(A.Refused):
        env.issuer.issue(swapped, A.SUPERVISED, approval)
    doctored = A.Approval(A.ApprovalPrompt(**{**p.__dict__, "binding_message": "Approve? yes"}), approval.response)
    with pytest.raises(A.Refused, match="binding message"):
        env.issuer.issue(ACTION, A.SUPERVISED, doctored)
    with pytest.raises(A.Refused):
        env.issuer.issue(ACTION, A.SUPERVISED, None)
    assert env.issuer.issue(ACTION, A.SUPERVISED, approval)


# --------------------------------------------------------------------------- Section 7: enforcement

@pytest.fixture
def granted(env):
    d = env.runtime.intercept(ACTION)
    assert d.authorized
    return d.credential


@pytest.mark.parametrize("field,value", [
    ("actor", "nhe:mallory"), ("resource", "https://bank.example/api/other"),
    ("operation", "transfer.delete"), ("parameters", {**ACTION.parameters, "amount_cents": 150000})])
def test_bound_claim_mismatch_rejected(env, granted, field, value):
    forwarded = A.Action(**{**ACTION.__dict__, field: value})
    with pytest.raises(A.Refused):
        env.ep.admit(granted, forwarded)
    env.ep.admit(granted, ACTION)   # a rejected presentation did not consume it


def test_reordered_parameters_still_match(env, granted):
    env.ep.admit(granted, A.Action(**{**ACTION.__dict__, "parameters": dict(reversed(list(ACTION.parameters.items())))}))


def test_altered_claim_breaks_signature(env, granted):
    h, p, s = granted.split(".")
    claims = json.loads(b64d(p))
    claims["pdg"] = indep_digest({"to": "acct-evil"})
    altered = h + "." + b64e(json.dumps(claims).encode()) + "." + s
    with pytest.raises(A.Refused, match="signature"):
        env.ep.admit(altered, A.Action(**{**ACTION.__dict__, "parameters": {"to": "acct-evil"}}))
    with pytest.raises(InvalidSignature):   # and independently: the signature no longer covers it
        indep_decode(altered, env.issuer_key.public_key())


def test_replay_rejected_across_restart(env, granted, tmp_path):
    env.ep.admit(granted, ACTION)
    with pytest.raises(A.Refused, match="already used"):
        env.ep.admit(granted, ACTION)
    reopened = A.EnforcementPoint(env.ep.trusted, A.SQLiteConsumptionStore(tmp_path / "consumed.db"), env.clock)
    with pytest.raises(A.Refused, match="already used"):
        reopened.admit(granted, ACTION)


def test_lifetime_and_skew(env, granted):
    _, c = indep_decode(granted, env.issuer_key.public_key())
    env.clock.t = c["exp"] + A.DEFAULT_SKEW + 1
    with pytest.raises(A.Refused, match="expired"):
        env.ep.admit(granted, ACTION)
    env.clock.t = c["exp"] + A.DEFAULT_SKEW
    env.ep.admit(granted, ACTION)


def test_future_issuance_beyond_skew_rejected(env):
    env.clock.t += A.DEFAULT_SKEW + 5
    act = A.Action("nhe:a", "r", "status.read", {})
    cred = env.runtime.intercept(act).credential
    env.clock.t -= A.DEFAULT_SKEW + 5
    with pytest.raises(A.Refused, match="future"):
        env.ep.admit(cred, act)


def test_lifetime_measured_from_issuance(env, tmp_path):
    long_issuer = A.CredentialIssuer("nhe:runtime:1", env.issuer_key, env.clock, lifetime=A.MAX_LIFETIME)
    strict = A.EnforcementPoint(env.ep.trusted, env.store, env.clock, max_lifetime=60)
    act = A.Action("nhe:a", "r", "status.read", {})
    with pytest.raises(A.Refused, match="lifetime"):
        strict.admit(long_issuer.issue(act, A.AUTONOMOUS), act)


def test_header_and_trust_checks(env, granted):
    h, p, s = granted.split(".")
    none_alg = b64e(json.dumps({"alg": "none", "typ": "nhe-ic+jwt", "kid": env.issuer.kid}).encode())
    with pytest.raises(A.Refused):
        env.ep.admit(none_alg + "." + p + ".", ACTION)
    stranger = Ed25519PrivateKey.generate()
    ep2 = A.EnforcementPoint({"other": ("nhe:runtime:2", stranger.public_key())}, env.store, env.clock)
    with pytest.raises(A.Refused, match="untrusted"):
        ep2.admit(granted, ACTION)


def test_nondurable_store_refused(env):
    class Mem:
        def consume(self, key, not_after):
            return True
    with pytest.raises(NHEError, match="durable"):
        A.EnforcementPoint(env.ep.trusted, Mem(), env.clock)
    with pytest.raises(NHEError, match="durable"):
        A.ActionTokens(b"k" * 32, Mem(), env.clock)


def test_enforcement_point_mode_consumes_before_forward(env, granted):
    seen = {}

    class Broker:
        def obtain(self, claims, action):
            seen["broker_jti"] = claims["jti"]
            return "one-time-secret"

    ep = A.EnforcementPoint(env.ep.trusted, env.store, env.clock, mode=A.ENFORCEMENT_POINT, broker=Broker())

    def send(action, secret):
        # At forward time the identifier is already consumed: a second consume must fail.
        seen["was_consumed"] = not env.store.consume("jti:nhe:runtime:1:" + seen["broker_jti"], 0)
        return ("sent", secret)

    assert ep.forward(granted, ACTION, send) == ("sent", "one-time-secret")
    assert seen["was_consumed"] is True


def test_broker_failure_fails_closed_and_burns_credential(env, granted):
    class Broken:
        def obtain(self, claims, action):
            raise TimeoutError

    ep = A.EnforcementPoint(env.ep.trusted, env.store, env.clock, mode=A.ENFORCEMENT_POINT, broker=Broken())
    with pytest.raises(A.Refused, match="backend secret"):
        ep.forward(granted, ACTION, lambda a, s: pytest.fail("forwarded without a secret"))
    with pytest.raises(A.Refused, match="already used"):
        env.ep.admit(granted, ACTION)


def test_enforcement_point_mode_needs_broker(env):
    with pytest.raises(NHEError):
        A.EnforcementPoint(env.ep.trusted, env.store, env.clock, mode=A.ENFORCEMENT_POINT)
    with pytest.raises(NHEError):
        A.EnforcementPoint(env.ep.trusted, env.store, env.clock, skew=A.MAX_SKEW + 1)


def test_runtime_needs_a_log(env):
    with pytest.raises(NHEError):
        A.SecurityRuntime(env.policy, env.issuer, env.backchannel, None)


def test_issuer_checks_prompt_digest_and_action_each(env):
    p = _begin(env)
    approval = env.backchannel.complete(_respond(env, p), p.auth_req_id)
    wrong_digest = A.Approval(A.ApprovalPrompt(**{**p.__dict__, "digest": indep_digest({"x": 1})}), approval.response)
    with pytest.raises(A.Refused, match="digest"):
        env.issuer.issue(ACTION, A.SUPERVISED, wrong_digest)
    # Same parameters (so the same digest line), different actor: only the action comparison catches it.
    other_actor = A.Action("nhe:mallory", ACTION.resource, ACTION.operation, ACTION.parameters)
    with pytest.raises(A.Refused, match="approved action"):
        env.issuer.issue(other_actor, A.SUPERVISED, approval)
