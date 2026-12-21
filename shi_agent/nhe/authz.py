# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/authz.py - NHE Backchannel Authorization, per draft-ruvalcaba-nhe-authz-00.

Graduated autonomy and intent-scoped credentials for autonomous agent actions:

  * Section 4: a security runtime classifies each intercepted action by sensitivity into one of three
    autonomy modes, autonomous, supervised or denied (SensitivityPolicy, SecurityRuntime.intercept).
  * Section 5: a supervised action becomes a backchannel approval request with an authentication
    request identifier and a human-readable binding message, routed over one or more channels; the
    response must carry that identifier and an HMAC-signed, single-use, expiring action token
    (Backchannel, ActionTokens, Approver, KeyApprover).
  * Section 6: on authorization the runtime issues an intent-scoped credential, a compact JWS (JWT)
    signed with EdDSA over Ed25519, whose signed claims bind the target resource (aud), the actor
    (act.sub), the operation (op) and a digest of the RFC 8785 canonical parameters (pdg, pdg_alg).
    The same digest appears in the binding message and is checked at issuance (CredentialIssuer).
  * Section 7: an enforcement point verifies that the bound claims match the operation actually being
    forwarded, enforces lifetime from issuance with a bounded clock skew, and atomically consumes the
    credential's jti in a durable store before forwarding, in resource-validated or enforcement-point
    mode (EnforcementPoint, ConsumptionStore, SQLiteConsumptionStore, BackendSecretBroker).
  * Section 9: every failure path is a denial, and every denial is logged.

The wire encodings are deferred by the draft (Section 8); every encoding chosen here is listed, with the
section it fills, in docs/nhe/authz.md.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .common import NHEError, jcs

DRAFT = "draft-ruvalcaba-nhe-authz-00"

# --------------------------------------------------------------------------- Section 4: autonomy modes

AUTONOMOUS = "autonomous"
SUPERVISED = "supervised"
DENIED = "denied"
MODES = (AUTONOMOUS, SUPERVISED, DENIED)

# Section 5 names "critical" sensitivity; the other three levels are this implementation's choice.
LOW = "low"
MODERATE = "moderate"
HIGH = "high"
CRITICAL = "critical"
SENSITIVITIES = (LOW, MODERATE, HIGH, CRITICAL)

# Section 6 "hashed with a named function": names from the IANA Named Information Hash Algorithm Registry.
DIGESTS: dict[str, Callable[[bytes], "hashlib._Hash"]] = {"sha-256": hashlib.sha256, "sha3-256": hashlib.sha3_256}
DEFAULT_DIGEST = "sha-256"

JWS_ALG = "EdDSA"
JWS_TYP = "nhe-ic+jwt"
TOKEN_VERSION = "nhe-at1"

DEFAULT_LIFETIME = 60          # seconds, credential lifetime measured from issuance (Section 7)
MAX_LIFETIME = 300
DEFAULT_SKEW = 30              # seconds, bounded skew tolerance (Section 7)
MAX_SKEW = 120
DEFAULT_REQUEST_TTL = 300      # seconds an approval request and its action token stay valid (Section 5)
MAX_REQUEST_TTL = 3600
MIN_HMAC_KEY = 32


# --------------------------------------------------------------------------- small helpers

def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


_B64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _b64d(s: str, what: str) -> bytes:
    """Strict base64url without padding: any other character, or a non-canonical tail, is refused."""
    if not isinstance(s, str) or not s or not set(s) <= _B64_ALPHABET or len(s) % 4 == 1:
        raise NHEError(f"{what}: not unpadded base64url")
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if _b64e(b) != s:
        raise NHEError(f"{what}: non-canonical base64url")
    return b


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise NHEError(f"duplicate member {k!r}")
        d[k] = v
    return d


def _refuse_float(s):
    raise NHEError("floats are not used in NHE authz messages")


def _refuse_constant(s):
    raise NHEError(f"{s} is not JSON")


def _parse_json(b: bytes, what: str) -> dict:
    try:
        obj = json.loads(b.decode("utf-8"), object_pairs_hook=_no_dupes, parse_float=_refuse_float,
                         parse_constant=_refuse_constant)
    except NHEError as e:
        raise NHEError(f"{what}: {e}") from None
    except (UnicodeDecodeError, ValueError):
        raise NHEError(f"{what}: not JSON") from None
    if not isinstance(obj, dict):
        raise NHEError(f"{what}: not a JSON object")
    return obj


def _int(v, what: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise NHEError(f"{what}: must be an integer")
    return v


def _str(v, what: str) -> str:
    if not isinstance(v, str) or not v:
        raise NHEError(f"{what}: must be a non-empty string")
    return v


def _rfc3339(t: int) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Clock(Protocol):
    """The time source. Section 7 requires a synchronized one; synchronizing it is the operator's job."""

    def now(self) -> float: ...


class SystemClock:
    """Host time. Correct only if the host is synchronized (NTP or equivalent); that is not checked here."""

    def now(self) -> float:
        return time.time()


def _now(clock: Clock) -> int:
    t = clock.now()
    if isinstance(t, bool) or not isinstance(t, (int, float)) or t != t:
        raise NHEError("clock returned no usable time")
    return int(t)


# --------------------------------------------------------------------------- the action and its digest

@dataclass(frozen=True)
class Action:
    """One intercepted outbound action: who attempts it, against what, which operation, with what.

    parameters is a JSON object in the restricted RFC 8785 value set of common.jcs (no floats)."""
    actor: str
    resource: str
    operation: str
    parameters: dict

    def __post_init__(self):
        _str(self.actor, "actor")
        _str(self.resource, "resource")
        _str(self.operation, "operation")
        if not isinstance(self.parameters, dict):
            raise NHEError("parameters must be a JSON object")
        jcs(self.parameters)  # refuses anything with no canonical form


def canonical_parameters(parameters: dict) -> bytes:
    """Section 6: the JSON Canonicalization Scheme (RFC 8785) form of the operation parameters."""
    if not isinstance(parameters, dict):
        raise NHEError("parameters must be a JSON object")
    return jcs(parameters)


def parameter_digest(parameters: dict, alg: str = DEFAULT_DIGEST) -> str:
    """Section 6: the named-function digest of the canonical parameters, as lowercase hexadecimal.

    This one function is used for the binding message, at issuance and at enforcement, so the
    canonicalization is identical at all three points as Section 9 requires."""
    if alg not in DIGESTS:
        raise NHEError(f"digest function {alg!r} is not implemented here")
    return DIGESTS[alg](canonical_parameters(parameters)).hexdigest()


# --------------------------------------------------------------------------- Section 4: classification

class SensitivityPolicy:
    """Section 4: sensitivity assessment (policy) and the three-mode outcome it maps to.

    rules maps (resource, operation) to a sensitivity; a "*" resource matches any resource for that
    operation, an exact rule wins over it. modes maps every sensitivity to a mode. An action no rule
    covers cannot be assessed and is refused, never given a default."""

    def __init__(self, rules: dict[tuple[str, str], str], modes: dict[str, str] | None = None):
        modes = dict(modes) if modes is not None else {LOW: AUTONOMOUS, MODERATE: SUPERVISED,
                                                         HIGH: SUPERVISED, CRITICAL: SUPERVISED}
        if set(modes) != set(SENSITIVITIES):
            raise NHEError(f"modes must map exactly {SENSITIVITIES}")
        for s, m in modes.items():
            if m not in MODES:
                raise NHEError(f"unknown autonomy mode {m!r}")
        if modes[CRITICAL] == AUTONOMOUS:
            raise NHEError("a critical action cannot be autonomous: consequential actions need a human grant")
        for key, s in rules.items():
            if not (isinstance(key, tuple) and len(key) == 2 and all(isinstance(x, str) and x for x in key)):
                raise NHEError(f"rule key {key!r} must be (resource, operation)")
            if s not in SENSITIVITIES:
                raise NHEError(f"unknown sensitivity {s!r}")
        self.rules = dict(rules)
        self.modes = modes

    def assess(self, action: Action) -> str:
        s = self.rules.get((action.resource, action.operation)) or self.rules.get(("*", action.operation))
        if s is None:
            raise NHEError(f"no sensitivity rule covers {action.operation!r} on {action.resource!r}")
        return s

    def classify(self, action: Action) -> tuple[str, str]:
        s = self.assess(action)
        return s, self.modes[s]


# --------------------------------------------------------------------------- Section 5: binding message

def _show(s: str) -> str:
    """Render untrusted text for a human: ASCII only, so bidirectional overrides, invisible characters
    and lookalike letters cannot make the approver read something other than what is bound."""
    return json.dumps(s, ensure_ascii=True)


def binding_message(action: Action, auth_req_id: str, sensitivity: str, expires: int,
                    digest_alg: str = DEFAULT_DIGEST) -> str:
    """Section 5: the human-readable rendering of the exact operation, carrying the Section 6 digest.

    The parameters are shown in full (never truncated) as their canonical JSON, escaped to ASCII. The
    digest line is the same value that scopes the credential (the digest linkage)."""
    params = json.dumps(json.loads(canonical_parameters(action.parameters)), ensure_ascii=True,
                        separators=(",", ":"), sort_keys=False)
    return "\n".join([
        "An autonomous agent asks your approval for one action.",
        f"Actor: {_show(action.actor)}",
        f"Operation: {_show(action.operation)}",
        f"Target: {_show(action.resource)}",
        f"Parameters (RFC 8785 canonical JSON): {params}",
        f"Parameter digest ({digest_alg}): {parameter_digest(action.parameters, digest_alg)}",
        f"Sensitivity: {sensitivity}",
        f"Request: {auth_req_id}",
        f"Expires: {_rfc3339(expires)}",
        "Approving authorizes exactly this operation with exactly these parameters, once.",
    ])


# --------------------------------------------------------------------------- consumption store (Section 7)

@runtime_checkable
class ConsumptionStore(Protocol):
    """Section 7: a shared, durable, low-latency store of consumed identifiers.

    consume(key, not_after) atomically records key and returns True if it was not already recorded,
    False if it was. not_after is the time after which the record may be pruned. durable must be True;
    an in-memory list leaves the window Section 9 warns about and is refused."""
    durable: bool

    def consume(self, key: str, not_after: int) -> bool: ...


class SQLiteConsumptionStore:
    """A durable ConsumptionStore on one SQLite file. Atomic by primary key; survives restarts and is
    shared by every process on the host that opens the same file. Replicas on different hosts need a
    backend with the same contract (for example a database with a unique key)."""
    durable = True

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._lock = threading.Lock()
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS consumed (key TEXT PRIMARY KEY, not_after INTEGER NOT NULL)")

    def _connect(self):
        return sqlite3.connect(self.path, timeout=5, isolation_level=None)

    def consume(self, key: str, not_after: int) -> bool:
        _str(key, "consumption key")
        _int(not_after, "not_after")
        with self._lock:
            db = self._connect()
            try:
                db.execute("INSERT INTO consumed (key, not_after) VALUES (?, ?)", (key, not_after))
                return True
            except sqlite3.IntegrityError:
                return False
            finally:
                db.close()

    def prune(self, now: int) -> int:
        """Drop records whose not_after has passed; the time check already refuses those credentials."""
        with self._lock:
            db = self._connect()
            try:
                return db.execute("DELETE FROM consumed WHERE not_after < ?", (now,)).rowcount
            finally:
                db.close()


def _require_durable(store) -> None:
    if getattr(store, "durable", None) is not True or not callable(getattr(store, "consume", None)):
        raise NHEError("a single-use guarantee needs a durable consumption store (Section 7)")


# --------------------------------------------------------------------------- Section 5: action tokens

class ActionTokens:
    """Section 5: HMAC-signed, single-use, expiring action tokens for link and reply channels.

    A token binds one authentication request identifier and one parameter digest, so it cannot approve
    a different pending request. Form: "nhe-at1." + base64url(JCS payload) + "." + base64url(HMAC-SHA-256
    over the first two parts). Single use is recorded in a durable ConsumptionStore."""

    def __init__(self, key: bytes, store: ConsumptionStore, clock: Clock):
        if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_HMAC_KEY:
            raise NHEError(f"the action-token HMAC key must be at least {MIN_HMAC_KEY} octets")
        _require_durable(store)
        self._key = bytes(key)
        self.store = store
        self.clock = clock

    def _mac(self, signing_input: str) -> bytes:
        return hmac.new(self._key, signing_input.encode("ascii"), hashlib.sha256).digest()

    def mint(self, auth_req_id: str, digest: str, expires: int) -> str:
        payload = {"rid": _str(auth_req_id, "auth_req_id"), "dig": _str(digest, "digest"),
                   "exp": _int(expires, "expires"), "nonce": secrets.token_hex(16)}
        signing_input = TOKEN_VERSION + "." + _b64e(jcs(payload))
        return signing_input + "." + _b64e(self._mac(signing_input))

    def redeem(self, token: str, auth_req_id: str, digest: str) -> None:
        """Verify and consume. Raises NHEError on a forged, mismatched, expired or reused token."""
        if not isinstance(token, str) or token.count(".") != 2:
            raise NHEError("action token: malformed")
        version, body, mac = token.split(".")
        if version != TOKEN_VERSION:
            raise NHEError("action token: unknown version")
        if not hmac.compare_digest(self._mac(version + "." + body), _b64d(mac, "action token mac")):
            raise NHEError("action token: HMAC does not verify")
        p = _parse_json(_b64d(body, "action token payload"), "action token payload")
        if set(p) != {"rid", "dig", "exp", "nonce"}:
            raise NHEError("action token: unexpected members")
        if not hmac.compare_digest(_str(p["rid"], "rid"), auth_req_id):
            raise NHEError("action token: issued for a different request")
        if not hmac.compare_digest(_str(p["dig"], "dig"), digest):
            raise NHEError("action token: issued for a different operation")
        exp = _int(p["exp"], "exp")
        if _now(self.clock) > exp:
            raise NHEError("action token: expired")
        if not self.store.consume("at:" + hashlib.sha256(token.encode("ascii")).hexdigest(), exp):
            raise NHEError("action token: already used")


# --------------------------------------------------------------------------- Section 5: approval flow

@dataclass(frozen=True)
class ApprovalPrompt:
    """What reaches the approver: the request identifier, the binding message and the action token."""
    auth_req_id: str
    action: Action
    sensitivity: str
    digest_alg: str
    digest: str
    binding_message: str
    action_token: str
    expires: int


@dataclass(frozen=True)
class ApprovalResponse:
    """The approver's answer. decision is "grant" or "deny"; proof authenticates the approver."""
    auth_req_id: str
    decision: str
    action_token: str
    approver: str
    proof: str = ""


@dataclass(frozen=True)
class Approval:
    """A verified positive approval of one prompt."""
    prompt: ApprovalPrompt
    response: ApprovalResponse


class Approver(Protocol):
    """The human (or delegated authority) of Section 3. shi-agent plugs its DRI in here.

    decide shows the prompt's binding message to the human and returns their response, or None on
    timeout or no answer. authenticate checks the response's proof against the approver's credential
    (a key unlocked by a passphrase today, a FIDO2 assertion later)."""
    identity: str

    def decide(self, prompt: ApprovalPrompt) -> ApprovalResponse | None: ...

    def authenticate(self, prompt: ApprovalPrompt, response: ApprovalResponse) -> bool: ...


def approval_statement(prompt: ApprovalPrompt, decision: str, approver: str) -> bytes:
    """What a KeyApprover signs: the request identifier, the decision, and the digest it saw."""
    return jcs({"auth_req_id": prompt.auth_req_id, "decision": decision, "approver": approver,
                "digest_alg": prompt.digest_alg, "digest": prompt.digest, "draft": DRAFT})


class KeyApprover:
    """An Approver whose answers are signed with an Ed25519 key, such as the shi-agent DRI key.

    ask(prompt) is the human step: it shows prompt.binding_message, and returns None (no answer) or
    (decision, private_key), the key unlocked for this one answer (for the DRI, by the passphrase).
    The key is used for one signature and not kept. authenticate needs only the public key."""

    def __init__(self, identity: str, public_key: Ed25519PublicKey | bytes,
                 ask: Callable[[ApprovalPrompt], tuple[str, Ed25519PrivateKey] | None] | None = None):
        self.identity = _str(identity, "approver identity")
        if isinstance(public_key, (bytes, bytearray)):
            public_key = Ed25519PublicKey.from_public_bytes(bytes(public_key))
        self._pub = public_key
        self._ask = ask

    def decide(self, prompt: ApprovalPrompt) -> ApprovalResponse | None:
        if self._ask is None:
            return None
        got = self._ask(prompt)
        if got is None:
            return None
        decision, key = got
        if decision not in ("grant", "deny"):
            raise NHEError(f"decision {decision!r} is neither grant nor deny")
        sig = key.sign(approval_statement(prompt, decision, self.identity))
        return ApprovalResponse(prompt.auth_req_id, decision, prompt.action_token, self.identity, sig.hex())

    def authenticate(self, prompt: ApprovalPrompt, response: ApprovalResponse) -> bool:
        try:
            self._pub.verify(bytes.fromhex(response.proof),
                             approval_statement(prompt, response.decision, response.approver))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False


class Channel(Protocol):
    """One route to the approver. deliver returns True only on confirmed delivery.

    authenticated_delivery is True for a channel that authenticates the recipient and confirms delivery
    (Section 5 requires one for critical actions); False for, for example, plain SMS (Section 9)."""
    name: str
    authenticated_delivery: bool

    def deliver(self, prompt: ApprovalPrompt) -> bool: ...


class Refused(NHEError):
    """An authorization outcome that is a denial (Section 9: no approval, no credential, no execution)."""


class Backchannel:
    """Section 5: create the request, route it over the channels, verify the response.

    Pending requests live in this process only: a restart loses them, and they are then denied, which
    is the fail-closed direction."""

    def __init__(self, approver: Approver, channels: Iterable[Channel], tokens: ActionTokens, clock: Clock,
                 request_ttl: int = DEFAULT_REQUEST_TTL, digest_alg: str = DEFAULT_DIGEST):
        self.approver = approver
        self.channels = list(channels)
        if not self.channels:
            raise NHEError("a backchannel needs at least one channel")
        if not 0 < _int(request_ttl, "request_ttl") <= MAX_REQUEST_TTL:
            raise NHEError(f"request_ttl must be in (0, {MAX_REQUEST_TTL}] seconds")
        if digest_alg not in DIGESTS:
            raise NHEError(f"digest function {digest_alg!r} is not implemented here")
        self.tokens, self.clock, self.request_ttl, self.digest_alg = tokens, clock, request_ttl, digest_alg
        self._pending: dict[str, ApprovalPrompt] = {}
        self._lock = threading.Lock()

    def begin(self, action: Action, sensitivity: str) -> ApprovalPrompt:
        if sensitivity not in SENSITIVITIES:
            raise NHEError(f"unknown sensitivity {sensitivity!r}")
        rid = secrets.token_urlsafe(16)
        expires = _now(self.clock) + self.request_ttl
        digest = parameter_digest(action.parameters, self.digest_alg)
        prompt = ApprovalPrompt(rid, action, sensitivity, self.digest_alg, digest,
                                binding_message(action, rid, sensitivity, expires, self.digest_alg),
                                self.tokens.mint(rid, digest, expires), expires)
        eligible = [c for c in self.channels if sensitivity != CRITICAL or getattr(c, "authenticated_delivery", None) is True]
        if not eligible:
            raise Refused("a critical action needs a channel with authenticated delivery confirmation")
        delivered = 0
        for c in eligible:
            try:
                delivered += c.deliver(prompt) is True
            except Exception:  # one failed channel is not a failed flow; all failed is (below)
                pass
        if not delivered:
            raise Refused("delivery failed on every channel")
        with self._lock:
            self._pending[rid] = prompt
        return prompt

    def cancel(self, auth_req_id: str) -> None:
        with self._lock:
            self._pending.pop(auth_req_id, None)

    def complete(self, response: ApprovalResponse | None, auth_req_id: str | None = None) -> Approval:
        """Verify a response against its request. Anything but a verified grant raises Refused."""
        if response is None:
            if auth_req_id is not None:
                self.cancel(auth_req_id)
            raise Refused("approver timeout: no response")
        if not isinstance(response, ApprovalResponse):
            raise Refused("response is not an ApprovalResponse")
        if not isinstance(response.auth_req_id, str):
            raise Refused("response carries no authentication request identifier")
        if auth_req_id is not None and not hmac.compare_digest(response.auth_req_id, auth_req_id):
            self.cancel(auth_req_id)
            raise Refused("response carries a different authentication request identifier")
        with self._lock:
            prompt = self._pending.pop(response.auth_req_id, None)
        if prompt is None:
            raise Refused("response names no pending request")
        if _now(self.clock) > prompt.expires:
            raise Refused("approval request expired")
        try:
            self.tokens.redeem(response.action_token, prompt.auth_req_id, prompt.digest)
        except NHEError as e:
            raise Refused(str(e)) from None
        if response.approver != self.approver.identity or not self.approver.authenticate(prompt, response):
            raise Refused("response is not authenticated as the approver")
        if response.decision != "grant":
            raise Refused("approver denied")
        return Approval(prompt, response)


# --------------------------------------------------------------------------- Section 6: the credential

def _pub_raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class CredentialIssuer:
    """Section 6: issues intent-scoped credentials as compact JWS, EdDSA over Ed25519 (RFC 8037).

    Claims: iss, aud (target resource), act {"sub": actor} (RFC 8693), op, pdg (parameter digest),
    pdg_alg, mode, iat, exp, jti, and for supervised actions rid (authentication request id) and apr
    (approver). The payload is the RFC 8785 form of the claims."""

    def __init__(self, issuer: str, key: Ed25519PrivateKey, clock: Clock, lifetime: int = DEFAULT_LIFETIME,
                 kid: str | None = None, digest_alg: str = DEFAULT_DIGEST):
        self.issuer = _str(issuer, "issuer")
        if not 0 < _int(lifetime, "lifetime") <= MAX_LIFETIME:
            raise NHEError(f"lifetime must be in (0, {MAX_LIFETIME}] seconds")
        if digest_alg not in DIGESTS:
            raise NHEError(f"digest function {digest_alg!r} is not implemented here")
        self._key, self.clock, self.lifetime, self.digest_alg = key, clock, lifetime, digest_alg
        self.public_key = key.public_key()
        self.kid = kid or hashlib.sha256(_pub_raw(self.public_key)).hexdigest()[:32]

    def issue(self, action: Action, mode: str, approval: Approval | None = None) -> str:
        digest = parameter_digest(action.parameters, self.digest_alg)
        if mode == AUTONOMOUS:
            if approval is not None:
                raise NHEError("an autonomous credential carries no approval")
        elif mode == SUPERVISED:
            if not isinstance(approval, Approval):
                raise Refused("a supervised action has no positive approval")
            p = approval.prompt
            # The digest linkage (Section 6): what the approver saw is what the credential binds.
            if p.action != action:
                raise Refused("approved action differs from the action being authorized")
            if p.digest_alg != self.digest_alg or not hmac.compare_digest(p.digest, digest):
                raise Refused("approved digest differs from the credential digest")
            if f"Parameter digest ({p.digest_alg}): {digest}" not in p.binding_message.splitlines():
                raise Refused("binding message does not show the credential digest")
        else:
            raise Refused(f"no credential for mode {mode!r}")
        now = _now(self.clock)
        claims = {"iss": self.issuer, "aud": action.resource, "act": {"sub": action.actor},
                  "op": action.operation, "pdg": digest, "pdg_alg": self.digest_alg, "mode": mode,
                  "iat": now, "exp": now + self.lifetime, "jti": secrets.token_urlsafe(16)}
        if mode == SUPERVISED:
            claims["rid"] = approval.prompt.auth_req_id
            claims["apr"] = approval.response.approver
        header = {"alg": JWS_ALG, "typ": JWS_TYP, "kid": self.kid}
        signing_input = _b64e(jcs(header)) + "." + _b64e(jcs(claims))
        return signing_input + "." + _b64e(self._key.sign(signing_input.encode("ascii")))


_REQUIRED = {"iss", "aud", "act", "op", "pdg", "pdg_alg", "mode", "iat", "exp", "jti"}
_SUPERVISED_ONLY = {"rid", "apr"}


def decode_unverified(credential: str) -> tuple[dict, dict]:
    """Header and claims, for display and debugging only. Never a basis for a decision."""
    if not isinstance(credential, str) or credential.count(".") != 2:
        raise NHEError("credential: not a compact JWS")
    h, p, _ = credential.split(".")
    return _parse_json(_b64d(h, "header"), "header"), _parse_json(_b64d(p, "payload"), "payload")


# --------------------------------------------------------------------------- Section 7: enforcement

class BackendSecretBroker(Protocol):
    """Enforcement-point mode: a just-in-time, single-operation backend secret for a verified operation."""

    def obtain(self, claims: dict, action: Action) -> Any: ...


RESOURCE_VALIDATED = "resource-validated"
ENFORCEMENT_POINT = "enforcement-point"


class EnforcementPoint:
    """Section 7: bound-claim match, lifetime from issuance with bounded skew, forward-time single use.

    trusted maps a kid to (issuer, Ed25519 public key). In resource-validated mode a credential-aware
    target calls admit() itself; in enforcement-point mode forward() verifies, consumes, obtains a
    backend secret from the broker and only then forwards."""

    def __init__(self, trusted: dict[str, tuple[str, Ed25519PublicKey]], store: ConsumptionStore, clock: Clock,
                 mode: str = RESOURCE_VALIDATED, broker: BackendSecretBroker | None = None,
                 max_lifetime: int = MAX_LIFETIME, skew: int = DEFAULT_SKEW,
                 log: Callable[[dict], None] | None = None):
        _require_durable(store)
        if mode not in (RESOURCE_VALIDATED, ENFORCEMENT_POINT):
            raise NHEError(f"unknown enforcement mode {mode!r}")
        if mode == ENFORCEMENT_POINT and broker is None:
            raise NHEError("enforcement-point mode needs a backend secret broker")
        if not 0 < _int(max_lifetime, "max_lifetime") <= MAX_LIFETIME:
            raise NHEError(f"max_lifetime must be in (0, {MAX_LIFETIME}]")
        if not 0 <= _int(skew, "skew") <= MAX_SKEW:
            raise NHEError(f"skew tolerance must be in [0, {MAX_SKEW}] seconds")
        if not trusted:
            raise NHEError("an enforcement point needs at least one trusted issuer key")
        self.trusted, self.store, self.clock, self.mode, self.broker = dict(trusted), store, clock, mode, broker
        self.max_lifetime, self.skew, self._log = max_lifetime, skew, log

    def _reject(self, why: str, extra: dict | None = None):
        if self._log is not None:
            self._log({"event": "rejected", "reason": why, **(extra or {})})
        raise Refused(why)

    def _verify(self, credential: str, action: Action) -> dict:
        if not isinstance(credential, str) or credential.count(".") != 2:
            self._reject("credential is not a compact JWS")
        h64, p64, s64 = credential.split(".")
        try:
            header = _parse_json(_b64d(h64, "header"), "header")
            sig = _b64d(s64, "signature")
            if set(header) != {"alg", "typ", "kid"} or header["alg"] != JWS_ALG or header["typ"] != JWS_TYP:
                raise NHEError("header must be exactly alg EdDSA, typ nhe-ic+jwt and kid")
            if header["kid"] not in self.trusted:
                raise NHEError("credential signed by an untrusted key")
            iss, pub = self.trusted[header["kid"]]
            try:
                pub.verify(sig, (h64 + "." + p64).encode("ascii"))
            except InvalidSignature:
                raise NHEError("signature does not verify") from None
            c = _parse_json(_b64d(p64, "payload"), "payload")
        except NHEError as e:
            self._reject(str(e))
        keys = set(c)
        mode = c.get("mode")
        expect = _REQUIRED | (_SUPERVISED_ONLY if mode == SUPERVISED else set())
        if mode not in (AUTONOMOUS, SUPERVISED) or keys != expect:
            self._reject("claims are not the intent-scoped claim set")
        # Bound-claim match against the operation actually being forwarded.
        if c["iss"] != iss:
            self._reject("issuer does not match the signing key")
        if c["aud"] != action.resource:
            self._reject("aud does not match the target resource", {"jti": c.get("jti")})
        if not isinstance(c["act"], dict) or set(c["act"]) != {"sub"} or c["act"]["sub"] != action.actor:
            self._reject("act.sub does not match the acting entity", {"jti": c.get("jti")})
        if c["op"] != action.operation:
            self._reject("op does not match the operation", {"jti": c.get("jti")})
        try:
            digest = parameter_digest(action.parameters, c["pdg_alg"])
        except NHEError as e:
            self._reject(str(e))
        if not isinstance(c["pdg"], str) or not hmac.compare_digest(c["pdg"], digest):
            self._reject("parameter digest does not match the parameters being forwarded", {"jti": c.get("jti")})
        # Lifetime measured from issuance, with a bounded skew tolerance.
        try:
            iat, exp, jti = _int(c["iat"], "iat"), _int(c["exp"], "exp"), _str(c["jti"], "jti")
            now = _now(self.clock)
        except NHEError as e:
            self._reject(str(e))
        if not iat < exp or exp - iat > self.max_lifetime:
            self._reject("credential lifetime exceeds the enforcement point's maximum")
        if iat > now + self.skew:
            self._reject("credential issued in the future beyond the skew tolerance")
        if now > exp + self.skew or now > iat + self.max_lifetime + self.skew:
            self._reject("credential expired")
        return c

    def admit(self, credential: str, action: Action) -> dict:
        """Verify every bound claim, then atomically consume the jti. Returns the claims; raises Refused.

        A caller that forwards must call this before forwarding (forward() does)."""
        c = self._verify(credential, action)
        try:
            fresh = self.store.consume("jti:" + c["iss"] + ":" + c["jti"], c["exp"] + self.skew)
        except Exception as e:  # a store that cannot answer is a refusal (Section 9)
            self._reject(f"consumption store error: {type(e).__name__}")
        if fresh is not True:
            self._reject("credential already used", {"jti": c["jti"]})
        if self._log is not None:
            self._log({"event": "consumed", "jti": c["jti"], "aud": c["aud"], "op": c["op"]})
        return c

    def forward(self, credential: str, action: Action, send: Callable[..., Any]) -> Any:
        """Admit, then forward. In enforcement-point mode send(action, secret) receives the just-in-time
        backend secret; in resource-validated mode send(action, credential) passes the credential on."""
        c = self.admit(credential, action)
        if self.mode == ENFORCEMENT_POINT:
            try:
                secret = self.broker.obtain(c, action)
            except Exception as e:
                self._reject(f"backend secret unavailable: {type(e).__name__}", {"jti": c["jti"]})
            if secret is None:
                self._reject("backend secret unavailable", {"jti": c["jti"]})
            return send(action, secret)
        return send(action, credential)


# --------------------------------------------------------------------------- the security runtime

@dataclass(frozen=True)
class Decision:
    """The outcome of intercepting one action. credential is None exactly when mode is denied."""
    mode: str
    sensitivity: str | None
    credential: str | None = None
    reason: str = ""
    auth_req_id: str | None = None

    @property
    def authorized(self) -> bool:
        return self.credential is not None


class SecurityRuntime:
    """Sections 4 to 6 and 9: intercept an action, classify it, run the backchannel flow if supervised,
    and issue a credential; on any failure deny and log. The entity holds no credential until here."""

    def __init__(self, policy: SensitivityPolicy, issuer: CredentialIssuer, backchannel: Backchannel | None,
                 log: Callable[[dict], None]):
        if not callable(log):
            raise NHEError("Section 9 requires denials to be logged: give the runtime a log sink")
        self.policy, self.issuer, self.backchannel, self.log = policy, issuer, backchannel, log

    def _deny(self, action, sensitivity, why, rid=None) -> Decision:
        self.log({"event": "denied", "reason": why, "actor": action.actor, "resource": action.resource,
                  "operation": action.operation, "sensitivity": sensitivity, "auth_req_id": rid})
        return Decision(DENIED, sensitivity, None, why, rid)

    def intercept(self, action: Action) -> Decision:
        sensitivity = rid = None
        try:
            sensitivity, mode = self.policy.classify(action)
            self.log({"event": "classified", "actor": action.actor, "resource": action.resource,
                      "operation": action.operation, "sensitivity": sensitivity, "mode": mode})
            if mode == DENIED:
                return self._deny(action, sensitivity, "denied by policy")
            approval = None
            if mode == SUPERVISED:
                if self.backchannel is None:
                    return self._deny(action, sensitivity, "supervised action and no backchannel")
                prompt = self.backchannel.begin(action, sensitivity)
                rid = prompt.auth_req_id
                self.log({"event": "approval_requested", "auth_req_id": rid, "digest": prompt.digest})
                try:
                    response = self.backchannel.approver.decide(prompt)
                except Exception:
                    self.backchannel.cancel(rid)
                    raise
                approval = self.backchannel.complete(response, rid)
            credential = self.issuer.issue(action, mode, approval)
            self.log({"event": "issued", "mode": mode, "auth_req_id": rid,
                      "jti": decode_unverified(credential)[1]["jti"]})
            return Decision(mode, sensitivity, credential, "", rid)
        except Exception as e:  # authorization-server error, timeout, expiry: fail closed (Section 9)
            return self._deny(action, sensitivity, f"{type(e).__name__}: {e}", rid)
