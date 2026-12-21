# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/mesh.py - draft-ruvalcaba-nhe-mesh-00, "The NHE Mesh Protocol: Entity-to-Entity Messaging and
Task Distribution" (revision -00, 11 August 2026).

What this module provides, by section of the draft:

  * Section 3 and 4: the message set (HEARTBEAT, SEND, CREATE, CLAIM, COMPLETE) over one common,
    signed envelope. Participants are named by their identity key hash (draft-ruvalcaba-nhe-identity-00
    section 3, "the stable identifier for the entity").
  * Section 4.1: presence (a monotonically increasing heartbeat sequence, PresenceTable), addressed
    messages, inbox retrieval with explicit acknowledgment. A message whose signature does not verify
    against the claimed sender is rejected.
  * Section 4.2: the task state machine OPEN -> CLAIMED -> COMPLETED, with CLAIMED -> OPEN when a
    creator-specified claim deadline passes. A task is a hash-linked chain of signed operations; every
    reader replays and verifies the whole chain, so no store has to be trusted (section 6, mutually
    distrusting participants). At-most-once assignment rests on one atomic primitive in the transport:
    append the operation at version N only if version N is still empty.
  * Section 6: every operation authenticated; replayed CLAIM or COMPLETE detected by task-state
    versioning (version plus the hash of the prior operation); authority to create, claim or complete
    is checked through a caller-supplied grant function, never assumed (section 2).

The -00 draft defers the wire encoding (section 5). The envelope here is a JSON object in the shared
canonical form (common.jcs). Two transports sit behind the small Transport interface: MemoryTransport
(in-process) and DirectoryTransport (a shared directory). Every choice that fills a gap in the draft is
listed in docs/nhe/mesh.md.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Iterable, Protocol

from .common import (
    ZERO32,
    HybridKey,
    HybridPublic,
    NHEError,
    hexlower,
    jcs,
    now_rfc3339,
    parse_rfc3339,
    sha3_256,
    unhex,
)

PROTOCOL = "nhe-mesh-00"
SIGNING_CONTEXT = PROTOCOL.encode() + b"\x00"

# Section 7: the two future registries, as this revision populates them.
MESSAGE_TYPES = ("HEARTBEAT", "SEND", "CREATE", "CLAIM", "COMPLETE")
TASK_OPERATIONS = ("CREATE", "CLAIM", "COMPLETE")
OPEN, CLAIMED, COMPLETED = "OPEN", "CLAIMED", "COMPLETED"
TASK_STATES = (OPEN, CLAIMED, COMPLETED)

NAME_OCTETS = 32        # identity key hash, SHA3-256
MSG_ID_OCTETS = 16
TASK_ID_OCTETS = 16

ENVELOPE_FIELDS = frozenset({"protocol", "type", "id", "sender", "recipient", "created_at", "body", "sig"})
BODY_FIELDS = {
    "HEARTBEAT": frozenset({"seq"}),
    "SEND": frozenset({"payload"}),
    "CREATE": frozenset({"task_id", "version", "prior", "scope", "descriptor", "claim_ttl_s"}),
    "CLAIM": frozenset({"task_id", "version", "prior"}),
    "COMPLETE": frozenset({"task_id", "version", "prior", "result"}),
}

# authorize(actor_name, operation, task_id) -> True only when the actor holds a grant for it.
Authorize = Callable[[str, str, str], bool]


# --------------------------------------------------------------------------- small checks

def _int(v, what: str, minimum: int = 0) -> int:
    if type(v) is not int or v < minimum:
        raise NHEError(f"{what}: must be an integer >= {minimum}")
    return v


def _name(v, what: str) -> str:
    unhex(v, NAME_OCTETS, what)
    return v


def _opaque(v, what: str) -> bytes:
    if not isinstance(v, str):
        raise NHEError(f"{what}: opaque octets are carried as lowercase hexadecimal")
    return unhex(v, None, what)


def _time(v, what: str) -> datetime:
    if not isinstance(v, str):
        raise NHEError(f"{what}: missing timestamp")
    return parse_rfc3339(v)


def name_of(public: HybridPublic) -> str:
    """A participant's name: the lowercase hex identity key hash (identity-00 section 3)."""
    return hexlower(public.key_hash())


def op_hash(env: dict) -> str:
    """Hash of a whole signed operation, used as the next operation's 'prior' (section 6 versioning)."""
    return hexlower(sha3_256(jcs(env)))


def strict_json(text: str | bytes) -> dict:
    """Parse JSON refusing duplicate member names and floats; the canonical form has neither."""
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise NHEError(f"duplicate member {k!r}")
            out[k] = v
        return out

    def no_float(s):
        raise NHEError("floats are not used in NHE records")
    try:
        obj = json.loads(text, object_pairs_hook=pairs, parse_float=no_float,
                         parse_constant=no_float)
    except json.JSONDecodeError as e:
        raise NHEError(f"not JSON: {e}") from None
    if not isinstance(obj, dict):
        raise NHEError("an envelope is a JSON object")
    return obj


# --------------------------------------------------------------------------- peer keys

class PeerKeys:
    """The verification keys of known participants, by name. Discovery of unknown peers is out of
    scope (section 1), so a sender this table does not hold cannot be verified and is refused."""

    def __init__(self, publics: Iterable[HybridPublic] = ()):
        self._keys: dict[str, HybridPublic] = {}
        for p in publics:
            self.add(p)

    def add(self, public: HybridPublic) -> str:
        n = name_of(public)
        self._keys[n] = public
        return n

    def get(self, name: str) -> HybridPublic:
        pub = self._keys.get(name)
        if pub is None:
            raise NHEError(f"participant {name[:16]}... is unknown; its signature cannot be verified")
        if name_of(pub) != name:
            raise NHEError("peer table entry does not hash to its name")
        return pub

    def __contains__(self, name: str) -> bool:
        return name in self._keys


# --------------------------------------------------------------------------- the envelope

def _check_scope(scope) -> dict:
    if not isinstance(scope, dict) or len(scope) != 1:
        raise NHEError("scope: exactly one of 'any' or 'peers'")
    if "any" in scope:
        if scope["any"] is not True:
            raise NHEError("scope.any: must be true")
        return scope
    if "peers" in scope:
        peers = scope["peers"]
        if not isinstance(peers, list) or not peers:
            raise NHEError("scope.peers: a non-empty list of participant names")
        for p in peers:
            _name(p, "scope.peers[]")
        if peers != sorted(set(peers)):
            raise NHEError("scope.peers: must be sorted and without duplicates")
        return scope
    raise NHEError("scope: exactly one of 'any' or 'peers'")


def in_scope(scope: dict, name: str) -> bool:
    return scope.get("any") is True or name in scope.get("peers", ())


def check_body(mtype: str, body) -> dict:
    """Validate a body against its message type. Unknown types and unknown members are refused."""
    if mtype not in BODY_FIELDS:
        raise NHEError(f"message type {mtype!r} is not in the message set")
    if not isinstance(body, dict) or set(body) != BODY_FIELDS[mtype]:
        raise NHEError(f"{mtype} body must carry exactly {sorted(BODY_FIELDS[mtype])}")
    if mtype == "HEARTBEAT":
        _int(body["seq"], "HEARTBEAT.seq")
    elif mtype == "SEND":
        _opaque(body["payload"], "SEND.payload")
    else:
        unhex(body["task_id"], TASK_ID_OCTETS, f"{mtype}.task_id")
        _int(body["version"], f"{mtype}.version")
        unhex(body["prior"], 32, f"{mtype}.prior")
        if mtype == "CREATE":
            if body["version"] != 0 or body["prior"] != hexlower(ZERO32):
                raise NHEError("CREATE is version 0 with an all-zero prior")
            _check_scope(body["scope"])
            _opaque(body["descriptor"], "CREATE.descriptor")
            if body["claim_ttl_s"] is not None:
                _int(body["claim_ttl_s"], "CREATE.claim_ttl_s", 1)
        else:
            if body["version"] < 1:
                raise NHEError(f"{mtype}.version: must follow a CREATE")
            if mtype == "COMPLETE":
                _opaque(body["result"], "COMPLETE.result")
    return body


def signing_input(env: dict) -> bytes:
    return SIGNING_CONTEXT + jcs({k: v for k, v in env.items() if k != "sig"})


def make_envelope(key: HybridKey, mtype: str, body: dict, *, recipient: str | None = None,
                  created_at: str | None = None, msg_id: str | None = None) -> dict:
    """Build and sign an envelope. SEND needs a recipient; every other type has none."""
    env = {
        "protocol": PROTOCOL,
        "type": mtype,
        "id": msg_id or hexlower(secrets.token_bytes(MSG_ID_OCTETS)),
        "sender": name_of(key.public),
        "recipient": recipient,
        "created_at": created_at or now_rfc3339(),
        "body": body,
    }
    _check_shape(env)
    env["sig"] = key.sign(signing_input(env))
    return env


def _check_shape(env: dict) -> None:
    if env.get("protocol") != PROTOCOL:
        raise NHEError(f"protocol {env.get('protocol')!r} is not {PROTOCOL}")
    mtype = env.get("type")
    if mtype not in MESSAGE_TYPES:
        raise NHEError(f"message type {mtype!r} is not in the message set")
    unhex(env.get("id"), MSG_ID_OCTETS, "id")
    _name(env.get("sender"), "sender")
    if mtype == "SEND":
        _name(env.get("recipient"), "recipient")
    elif env.get("recipient") is not None:
        raise NHEError(f"{mtype} is not addressed to a single recipient")
    _time(env.get("created_at"), "created_at")
    check_body(mtype, env.get("body"))
    jcs(env)


def verify_envelope(env, peers: PeerKeys) -> dict:
    """Section 4.1 and 6: refuse unless the envelope is well formed and its signature verifies, both
    halves, against the key of the sender it names. Returns the envelope unchanged."""
    if not isinstance(env, dict) or set(env) != ENVELOPE_FIELDS:
        raise NHEError(f"envelope must carry exactly {sorted(ENVELOPE_FIELDS)}")
    _check_shape(env)
    sig = env["sig"]
    if not isinstance(sig, dict):
        raise NHEError("sig: missing")
    if not peers.get(env["sender"]).verify(sig, signing_input(env)):
        raise NHEError("signature does not verify against the claimed sender identity")
    return env


# --------------------------------------------------------------------------- presence (section 4.1)

@dataclass
class PeerPresence:
    name: str
    seq: int
    last_id: str
    last_seen: datetime


class PresenceTable:
    """Tracks liveness from heartbeats. The sequence MUST increase per sender (section 4.1); an equal
    sequence is accepted only as a re-read of the very same announcement. Liveness is the time since
    the sender's last signed heartbeat, against a window the operator chooses (cadence is deferred to
    -01, section 5)."""

    def __init__(self, peers: PeerKeys, window_s: int, *, max_skew_s: int = 30):
        self.peers = peers
        self.window = timedelta(seconds=_int(window_s, "window_s", 1))
        self.skew = timedelta(seconds=_int(max_skew_s, "max_skew_s"))
        self._seen: dict[str, PeerPresence] = {}

    def observe(self, env: dict, now: datetime) -> PeerPresence:
        verify_envelope(env, self.peers)
        if env["type"] != "HEARTBEAT":
            raise NHEError("not a HEARTBEAT")
        at = parse_rfc3339(env["created_at"])
        if at > now + self.skew:
            raise NHEError("heartbeat is dated in the future")
        seq, prev = env["body"]["seq"], self._seen.get(env["sender"])
        if prev is not None:
            if seq == prev.seq and env["id"] == prev.last_id:
                return prev
            if seq <= prev.seq:
                raise NHEError(f"heartbeat sequence {seq} does not increase past {prev.seq}")
            if at < prev.last_seen:
                raise NHEError("heartbeat timestamp moves backwards")
        p = PeerPresence(env["sender"], seq, env["id"], at)
        self._seen[env["sender"]] = p
        return p

    def alive(self, name: str, now: datetime) -> bool:
        p = self._seen.get(name)
        return p is not None and now - p.last_seen <= self.window

    def known(self) -> dict[str, PeerPresence]:
        return dict(self._seen)


# --------------------------------------------------------------------------- task state (section 4.2)

@dataclass(frozen=True)
class TaskView:
    task_id: str
    state: str                  # effective state at the evaluation time: OPEN, CLAIMED or COMPLETED
    version: int                # index of the last operation in the chain
    head: str                   # op_hash of the last operation; the next operation's prior
    creator: str
    scope: dict
    descriptor: bytes
    claim_ttl_s: int | None
    claimant: str | None        # current claimant while CLAIMED; the completer once COMPLETED
    claimed_at: datetime | None
    result: bytes | None
    expired: bool = False       # True when the chain ends in a CLAIM whose deadline has passed

    @property
    def deadline(self) -> datetime | None:
        if self.claimed_at is None or self.claim_ttl_s is None:
            return None
        return self.claimed_at + timedelta(seconds=self.claim_ttl_s)


def _expired(claimed_at: datetime, ttl: int | None, at: datetime) -> bool:
    return ttl is not None and at > claimed_at + timedelta(seconds=ttl)


def replay_task(ops: list, peers: PeerKeys, authorize: Authorize, now: datetime, *,
                max_skew_s: int = 30) -> TaskView:
    """Verify a task's operation chain from its CREATE and return its state at `now`.

    Every operation is signed by its actor, authorized for that actor, numbered by its index, linked
    to the hash of the operation before it, dated no earlier than it, and legal in the state machine
    at its own signed time. Anything else refuses the whole chain."""
    if not isinstance(ops, list) or not ops:
        raise NHEError("a task chain starts with its CREATE")
    skew = timedelta(seconds=_int(max_skew_s, "max_skew_s"))
    state = None
    prior, prev_at = hexlower(ZERO32), None
    task_id = creator = scope = descriptor = ttl = claimant = claimed_at = result = None
    for i, env in enumerate(ops):
        verify_envelope(env, peers)
        mtype, body, actor = env["type"], env["body"], env["sender"]
        if mtype not in TASK_OPERATIONS:
            raise NHEError(f"operation {i}: {mtype} is not a task operation")
        if (i == 0) != (mtype == "CREATE"):
            raise NHEError(f"operation {i}: CREATE comes first and only first")
        if i and body["task_id"] != task_id:
            raise NHEError(f"operation {i}: belongs to another task")
        if body["version"] != i:
            raise NHEError(f"operation {i}: carries version {body['version']}")
        if body["prior"] != prior:
            raise NHEError(f"operation {i}: prior does not match the previous operation (replay?)")
        at = parse_rfc3339(env["created_at"])
        if prev_at is not None and at < prev_at:
            raise NHEError(f"operation {i}: dated before the operation it follows")
        if at > now + skew:
            raise NHEError(f"operation {i}: dated in the future")
        if authorize(actor, mtype, body["task_id"]) is not True:
            raise NHEError(f"operation {i}: {actor[:16]}... holds no grant to {mtype}")

        if mtype == "CREATE":
            task_id, creator, scope = body["task_id"], actor, body["scope"]
            descriptor, ttl = _opaque(body["descriptor"], "descriptor"), body["claim_ttl_s"]
            state = OPEN
        elif mtype == "CLAIM":
            reopened = state == CLAIMED and _expired(claimed_at, ttl, at)
            if state != OPEN and not reopened:
                raise NHEError(f"operation {i}: CLAIM on a task that is {state}")
            if not in_scope(scope, actor):
                raise NHEError(f"operation {i}: claimant is outside the task's scope")
            state, claimant, claimed_at = CLAIMED, actor, at
        else:  # COMPLETE
            if state != CLAIMED:
                raise NHEError(f"operation {i}: COMPLETE on a task that is {state}")
            if actor != claimant:
                raise NHEError(f"operation {i}: only the current claimant may COMPLETE")
            if _expired(claimed_at, ttl, at):
                raise NHEError(f"operation {i}: COMPLETE after the claim deadline")
            state, result = COMPLETED, _opaque(body["result"], "result")
        prior, prev_at = op_hash(env), at

    expired = state == CLAIMED and _expired(claimed_at, ttl, now)
    return TaskView(task_id=task_id, state=OPEN if expired else state, version=len(ops) - 1,
                    head=prior, creator=creator, scope=scope, descriptor=descriptor,
                    claim_ttl_s=ttl, claimant=None if expired else claimant,
                    claimed_at=None if expired else claimed_at,
                    result=result, expired=expired)


# --------------------------------------------------------------------------- the transport interface

class Transport(Protocol):
    """What the Mesh needs from a transport. The data it moves are already-signed envelopes, so a
    transport is trusted for availability only, never for integrity (section 6).

    append_op is the one atomic primitive: store `env` as operation `version` of `task_id` only if
    that slot is empty. It returns True if this call stored it, or if the slot already holds an
    identical envelope (so a retried CLAIM whose response was lost is safe, section 5); False if the
    slot holds anything else."""

    def deliver(self, recipient: str, env: dict) -> None: ...
    def fetch(self, recipient: str) -> list[dict]: ...
    def ack(self, recipient: str, msg_id: str) -> None: ...
    def announce(self, env: dict) -> None: ...
    def announcements(self) -> list[dict]: ...
    def append_op(self, task_id: str, version: int, env: dict) -> bool: ...
    def read_ops(self, task_id: str) -> list[dict]: ...
    def task_ids(self) -> list[str]: ...


class MemoryTransport:
    """In-process transport: one lock serializes every slot write, which makes append_op atomic."""

    def __init__(self):
        self._lock = threading.Lock()
        self._inbox: dict[str, dict[str, bytes]] = {}
        self._presence: dict[str, bytes] = {}
        self._tasks: dict[str, list[bytes]] = {}

    def deliver(self, recipient, env):
        with self._lock:
            self._inbox.setdefault(recipient, {})[env["id"]] = jcs(env)

    def fetch(self, recipient):
        with self._lock:
            return [strict_json(b) for b in self._inbox.get(recipient, {}).values()]

    def ack(self, recipient, msg_id):
        with self._lock:
            self._inbox.get(recipient, {}).pop(msg_id, None)

    def announce(self, env):
        with self._lock:
            self._presence[env["sender"]] = jcs(env)

    def announcements(self):
        with self._lock:
            return [strict_json(b) for b in self._presence.values()]

    def append_op(self, task_id, version, env):
        blob = jcs(env)
        with self._lock:
            chain = self._tasks.setdefault(task_id, [])
            if version < len(chain):
                return chain[version] == blob
            if version != len(chain):
                return False
            chain.append(blob)
            return True

    def read_ops(self, task_id):
        with self._lock:
            return [strict_json(b) for b in self._tasks.get(task_id, [])]

    def task_ids(self):
        with self._lock:
            return sorted(self._tasks)


class DirectoryTransport:
    """A shared-directory transport, usable across processes on one filesystem.

        <root>/inbox/<recipient>/<msg_id>.json     one file per undelivered message
        <root>/presence/<sender>.json              the latest heartbeat per sender
        <root>/tasks/<task_id>/<version>.json      one file per operation, never rewritten

    Files are written whole to <root>/tmp first. Inbox and presence files are then moved into place
    with os.replace. A task operation is published with os.link, which fails if the target exists:
    that hard link is the atomic claim, so two processes can never both write version N."""

    def __init__(self, root: str | os.PathLike):
        self.root = Path(root)
        for d in ("inbox", "presence", "tasks", "tmp"):
            (self.root / d).mkdir(parents=True, exist_ok=True)

    def _tmp(self, blob: bytes) -> Path:
        p = self.root / "tmp" / f"{uuid.uuid4().hex}.json"
        with open(p, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        return p

    @staticmethod
    def _safe(part: str, n: int) -> str:
        unhex(part, n, "path component")      # only lowercase hex names ever become paths
        return part

    def deliver(self, recipient, env):
        d = self.root / "inbox" / self._safe(recipient, NAME_OCTETS)
        d.mkdir(exist_ok=True)
        os.replace(self._tmp(jcs(env)), d / f"{self._safe(env['id'], MSG_ID_OCTETS)}.json")

    def fetch(self, recipient):
        d = self.root / "inbox" / self._safe(recipient, NAME_OCTETS)
        if not d.is_dir():
            return []
        return [self._load(p) for p in sorted(d.glob("*.json"))]

    def ack(self, recipient, msg_id):
        p = (self.root / "inbox" / self._safe(recipient, NAME_OCTETS)
             / f"{self._safe(msg_id, MSG_ID_OCTETS)}.json")
        try:
            p.unlink()
        except FileNotFoundError:
            pass

    def announce(self, env):
        os.replace(self._tmp(jcs(env)),
                   self.root / "presence" / f"{self._safe(env['sender'], NAME_OCTETS)}.json")

    def announcements(self):
        return [self._load(p) for p in sorted((self.root / "presence").glob("*.json"))]

    @staticmethod
    def _load(p: Path) -> dict:
        """An unreadable file becomes a placeholder that verify_envelope refuses, so one bad file
        is rejected and removed by the reader instead of blocking the whole inbox."""
        try:
            return strict_json(p.read_bytes())
        except (NHEError, OSError, UnicodeDecodeError) as e:
            return {"id": p.stem, "unparseable": str(e)}

    def append_op(self, task_id, version, env):
        d = self.root / "tasks" / self._safe(task_id, TASK_ID_OCTETS)
        d.mkdir(exist_ok=True)
        blob = jcs(env)
        target = d / f"{_int(version, 'version'):010d}.json"
        if version > 0 and not (d / f"{version - 1:010d}.json").exists():
            return False
        tmp = self._tmp(blob)
        try:
            os.link(tmp, target)
            return True
        except FileExistsError:
            return target.read_bytes() == blob
        finally:
            tmp.unlink()

    def read_ops(self, task_id):
        d = self.root / "tasks" / self._safe(task_id, TASK_ID_OCTETS)
        out, v = [], 0
        while (p := d / f"{v:010d}.json").exists():
            out.append(strict_json(p.read_bytes()))
            v += 1
        return out

    def task_ids(self):
        return sorted(p.name for p in (self.root / "tasks").iterdir() if p.is_dir())


# --------------------------------------------------------------------------- a participant

@dataclass(frozen=True)
class Message:
    id: str
    sender: str
    created_at: str
    payload: bytes
    envelope: dict = field(repr=False)


@dataclass(frozen=True)
class ClaimOutcome:
    won: bool
    task: TaskView          # the task as this participant observes it after the attempt


class Participant:
    """One NHE on the mesh. All state lives in the transport, except the set of message ids this
    participant has acknowledged (to refuse a replayed SEND) and its heartbeat counter."""

    def __init__(self, key: HybridKey, transport: Transport, peers: PeerKeys, authorize: Authorize, *,
                 presence_window_s: int, clock: Callable[[], str] = now_rfc3339, max_skew_s: int = 30,
                 heartbeat_seq: int = 0):
        if not callable(authorize):
            raise NHEError("authorize: a grant check is required; the Mesh grants no authority itself")
        self.key, self.transport, self.peers, self.authorize = key, transport, peers, authorize
        self.name = peers.add(key.public)
        self.clock, self.max_skew_s = clock, _int(max_skew_s, "max_skew_s")
        self._seq = _int(heartbeat_seq, "heartbeat_seq")
        self.presence = PresenceTable(peers, presence_window_s, max_skew_s=max_skew_s)
        self.acked: set[str] = set()
        self.rejected: list[tuple[str, str]] = []      # (where, reason), for inspection

    def _now(self) -> datetime:
        return parse_rfc3339(self.clock())

    def _env(self, mtype, body, recipient=None) -> dict:
        return make_envelope(self.key, mtype, body, recipient=recipient, created_at=self.clock())

    # presence
    def heartbeat(self) -> dict:
        self._seq += 1
        env = self._env("HEARTBEAT", {"seq": self._seq})
        self.transport.announce(env)
        return env

    def observe_presence(self) -> dict[str, PeerPresence]:
        now = self._now()
        for env in self.transport.announcements():
            try:
                self.presence.observe(env, now)
            except NHEError as e:
                self.rejected.append((f"heartbeat {env.get('id')}", str(e)))
        return self.presence.known()

    def alive(self, name: str) -> bool:
        return self.presence.alive(name, self._now())

    # messaging
    def send(self, recipient: str, payload: bytes) -> str:
        _name(recipient, "recipient")
        env = self._env("SEND", {"payload": hexlower(payload)}, recipient=recipient)
        self.transport.deliver(recipient, env)
        return env["id"]

    def receive(self) -> list[Message]:
        """Verified, not yet acknowledged messages addressed to this participant. A message that
        fails verification, is addressed elsewhere, or repeats an acknowledged id is removed from
        the inbox and recorded in self.rejected; it is never returned."""
        out = []
        for env in self.transport.fetch(self.name):
            mid = env.get("id") if isinstance(env, dict) else None
            try:
                verify_envelope(env, self.peers)
                if env["type"] != "SEND":
                    raise NHEError(f"{env['type']} does not belong in an inbox")
                if env["recipient"] != self.name:
                    raise NHEError("addressed to another participant")
                if env["id"] in self.acked:
                    raise NHEError("replay of an acknowledged message")
            except NHEError as e:
                self.rejected.append((f"message {mid}", str(e)))
                if isinstance(mid, str):
                    try:
                        self.transport.ack(self.name, mid)
                    except NHEError:
                        pass
                continue
            out.append(Message(env["id"], env["sender"], env["created_at"],
                               bytes.fromhex(env["body"]["payload"]), env))
        return out

    def ack(self, msg_id: str) -> None:
        self.acked.add(msg_id)
        self.transport.ack(self.name, msg_id)

    # tasks
    def task(self, task_id: str) -> TaskView:
        return replay_task(self.transport.read_ops(task_id), self.peers, self.authorize, self._now(),
                           max_skew_s=self.max_skew_s)

    def _grant(self, op: str, task_id: str) -> None:
        if self.authorize(self.name, op, task_id) is not True:
            raise NHEError(f"this participant holds no grant to {op}")

    def create_task(self, descriptor: bytes, *, scope: dict, claim_ttl_s: int | None,
                    task_id: str | None = None) -> TaskView:
        task_id = task_id or hexlower(secrets.token_bytes(TASK_ID_OCTETS))
        self._grant("CREATE", task_id)
        env = self._env("CREATE", {"task_id": task_id, "version": 0, "prior": hexlower(ZERO32),
                                   "scope": scope, "descriptor": hexlower(descriptor),
                                   "claim_ttl_s": claim_ttl_s})
        if not self.transport.append_op(task_id, 0, env):
            raise NHEError("a task with this id already exists")
        return self.task(task_id)

    def claim(self, task_id: str) -> ClaimOutcome:
        """Section 4.2: atomic, at most one winner. A loser observes the task as already claimed."""
        self._grant("CLAIM", task_id)
        view = self.task(task_id)
        if view.state == CLAIMED and view.claimant == self.name:
            return ClaimOutcome(True, view)     # a retry after a lost response: already ours
        if view.state != OPEN:
            return ClaimOutcome(False, view)
        if not in_scope(view.scope, self.name):
            raise NHEError("this participant is outside the task's scope")
        env = self._env("CLAIM", {"task_id": task_id, "version": view.version + 1, "prior": view.head})
        won = self.transport.append_op(task_id, view.version + 1, env)
        return ClaimOutcome(won, self.task(task_id))

    def complete(self, task_id: str, result: bytes) -> TaskView:
        self._grant("COMPLETE", task_id)
        view = self.task(task_id)
        if view.state != CLAIMED or view.claimant != self.name:
            raise NHEError(f"cannot COMPLETE: task is {view.state} and not claimed by this participant")
        env = self._env("COMPLETE", {"task_id": task_id, "version": view.version + 1,
                                     "prior": view.head, "result": hexlower(result)})
        if not self.transport.append_op(task_id, view.version + 1, env):
            raise NHEError("the task changed before COMPLETE landed")
        return self.task(task_id)

    def open_tasks(self, *, claimable: bool = False) -> list[TaskView]:
        """Enumerate OPEN tasks (section 4). A chain that does not verify is left out and recorded in
        self.rejected. With claimable=True, only tasks whose scope admits this participant."""
        out = []
        for tid in self.transport.task_ids():
            try:
                v = self.task(tid)
            except NHEError as e:
                self.rejected.append((f"task {tid}", str(e)))
                continue
            if v.state == OPEN and (not claimable or in_scope(v.scope, self.name)):
                out.append(v)
        return out
