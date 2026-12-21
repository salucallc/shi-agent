# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""nhe/bootstrap.py - draft-ruvalcaba-nhe-bootstrap-00, NHE Constrained Bootstrap.

A pure library: no network, no transport, no clock beyond the shared timestamp helper.

  * Section 4: the capability manifest, its validation, and its signature over the RFC 8785 canonical
    form with the signature fields excluded. Two signature methods: "hmac-sha256" under the
    coordinator-derived per-entity key, and "ed25519+ml-dsa-65" under the entity's own identity key.
  * Section 5: TierPolicy classifies a manifest into a capability tier by quantitative thresholds; the
    tier maps to a permission matrix; ConstraintManifest pairs the two.
  * Section 6: the six handshake steps as local data structures (RegistrationRequest, Provisioning,
    Registration) and the Coordinator that performs steps 3, 5 and 6. Steps 2 and 3 are bound to the
    mutually authenticated transport, which is not implemented here: the caller asserts it, and an
    unasserted channel is a refusal.
  * Section 6 step 3: derive_entity_key, HKDF-SHA256 (RFC 5869) from a coordinator master secret and
    the identity-bound entity identifier.
  * Section 7 and Section 9: dispatch gating, failing closed, and capability assurance results
    (demote or quarantine).

Every choice the draft leaves open is listed in docs/nhe/bootstrap.md.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .common import SUITE, HybridKey, HybridPublic, NHEError, hexlower, jcs, now_rfc3339, sha3_256, unhex

DRAFT = "draft-ruvalcaba-nhe-bootstrap-00"

# Section 4: "the signature and signature-method fields excluded from the signed content".
SIG_FIELD = "signature"
SIG_METHOD_FIELD = "signature_method"
SIGNATURE_FIELDS = (SIG_FIELD, SIG_METHOD_FIELD)

METHOD_MAC = "hmac-sha256"          # symmetric MAC under the coordinator-derived per-entity key
METHOD_HYBRID = SUITE               # asymmetric signature under the entity's identity key
METHODS = (METHOD_MAC, METHOD_HYBRID)

# Section 4: the minimum content of a manifest.
REQUIRED_FIELDS = ("entity_id", "resources", "actions", "inference", "network")

# Section 6 step 3: HKDF parameters (the draft names HKDF only "for example"; see bootstrap.md).
HKDF_SALT = b"draft-ruvalcaba-nhe-bootstrap-00"
HKDF_INFO_PREFIX = b"nhe-bootstrap per-entity key\x00"
KEY_LEN = 32
MIN_MASTER_SECRET = 32

# Section 6: the fixed, non-recursive sequence. Who acts, and whether the step is bound to the
# transport (and so is represented here only as data, with the transport itself deferred).
HANDSHAKE_STEPS = (
    (1, "entity", "introspect and build the capability manifest", False),
    (2, "entity", "register with the coordinator over a mutually authenticated transport", True),
    (3, "coordinator", "derive the per-entity key and return it once, with namespace and poll interval", True),
    (4, "entity", "re-sign the manifest with the derived or own asymmetric key and return it", False),
    (5, "coordinator", "verify by re-deriving the key or checking the registered public key", False),
    (6, "coordinator", "register the entity with its verified manifest, tier and key identifier", False),
)

CAPABILITY_NAMESPACES = ("action", "inference")


# --------------------------------------------------------------------------- Section 4: the manifest

def _nonempty_str(v, what):
    if not isinstance(v, str) or not v:
        raise NHEError(f"{what}: must be a non-empty string")
    return v


def _nonneg_int(v, what):
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise NHEError(f"{what}: must be a non-negative integer")
    return v


def validate_manifest(manifest) -> dict:
    """Section 4: refuse a manifest that lacks a required field or carries one in the wrong shape.
    Extra fields are allowed (the draft: "The specific fields are extensible") and are signed."""
    if not isinstance(manifest, dict):
        raise NHEError("manifest: must be a JSON object")
    for k in REQUIRED_FIELDS:
        if k not in manifest:
            raise NHEError(f"manifest: required field {k!r} is missing")
    unhex(manifest["entity_id"], 32, "manifest.entity_id")
    res = manifest["resources"]
    if not isinstance(res, dict):
        raise NHEError("manifest.resources: must be an object of resource name to integer")
    for name, v in res.items():
        _nonneg_int(v, f"manifest.resources.{name}")
    acts = manifest["actions"]
    if not isinstance(acts, list):
        raise NHEError("manifest.actions: must be an array")
    seen = set()
    for i, a in enumerate(acts):
        if not isinstance(a, dict):
            raise NHEError(f"manifest.actions[{i}]: must be an object")
        c = _nonempty_str(a.get("class"), f"manifest.actions[{i}].class")
        if not isinstance(a.get("physical"), bool):
            raise NHEError(f"manifest.actions[{i}].physical: must be true or false, never omitted")
        if c in seen:
            raise NHEError(f"manifest.actions: class {c!r} declared twice")
        seen.add(c)
    inf = manifest["inference"]
    if not isinstance(inf, list):
        raise NHEError("manifest.inference: must be an array")
    seen = set()
    for i, m in enumerate(inf):
        if not isinstance(m, dict):
            raise NHEError(f"manifest.inference[{i}]: must be an object")
        c = _nonempty_str(m.get("capability"), f"manifest.inference[{i}].capability")
        _nonneg_int(m.get("tokens_per_second"), f"manifest.inference[{i}].tokens_per_second")
        if c in seen:
            raise NHEError(f"manifest.inference: capability {c!r} declared twice")
        seen.add(c)
    if not isinstance(manifest["network"], dict):
        raise NHEError("manifest.network: must be an object")
    jcs(manifest)   # refuses floats, non-string keys and values with no JSON form
    return manifest


def build_manifest(entity_id: str, resources: dict, actions: list, inference: list, network: dict,
                   **extra) -> dict:
    """Section 6 step 1: assemble an unsigned manifest from introspection results."""
    clash = set(extra) & (set(REQUIRED_FIELDS) | set(SIGNATURE_FIELDS))
    if clash:
        raise NHEError(f"manifest: extension fields may not reuse {sorted(clash)}")
    m = {"entity_id": entity_id, "resources": dict(resources), "actions": copy.deepcopy(list(actions)),
         "inference": copy.deepcopy(list(inference)), "network": copy.deepcopy(dict(network)), **extra}
    return validate_manifest(m)


def unsigned(manifest: dict) -> dict:
    return {k: v for k, v in manifest.items() if k not in SIGNATURE_FIELDS}


def signed_content(manifest: dict) -> bytes:
    """Section 4: the canonical serialization with the signature and signature-method fields excluded."""
    return jcs(validate_manifest(unsigned(manifest)))


def declared_capabilities(manifest: dict) -> frozenset:
    """Namespaced capability names a manifest declares: action:<class> and inference:<capability>."""
    validate_manifest(manifest)
    return frozenset([f"action:{a['class']}" for a in manifest["actions"]]
                     + [f"inference:{m['capability']}" for m in manifest["inference"]])


def physical_actions(manifest: dict) -> frozenset:
    return frozenset(a["class"] for a in validate_manifest(manifest)["actions"] if a["physical"])


def derive_entity_key(master_secret: bytes, entity_id: str) -> bytes:
    """Section 6 step 3: HKDF-SHA256 (RFC 5869). IKM is the coordinator's master secret; the
    identity-bound identifier enters through info, so the key is knotted to that identifier."""
    if not isinstance(master_secret, (bytes, bytearray)) or len(master_secret) < MIN_MASTER_SECRET:
        raise NHEError(f"master secret: at least {MIN_MASTER_SECRET} octets are required")
    unhex(entity_id, 32, "entity_id")
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=HKDF_SALT,
                info=HKDF_INFO_PREFIX + entity_id.encode("ascii")).derive(bytes(master_secret))


def mac_key_id(key: bytes) -> str:
    """A key identifier that commits to a derived key without revealing it."""
    return hexlower(sha3_256(b"nhe-bootstrap key id\x00" + key))


def sign_manifest_mac(manifest: dict, key: bytes) -> dict:
    """Section 6 step 4, symmetric variant."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN:
        raise NHEError("per-entity key: wrong length")
    body = unsigned(manifest)
    tag = hmac.new(bytes(key), signed_content(body), hashlib.sha256).digest()
    return {**body, SIG_METHOD_FIELD: METHOD_MAC, SIG_FIELD: hexlower(tag)}


def sign_manifest_hybrid(manifest: dict, key: HybridKey) -> dict:
    """Section 6 step 4, asymmetric variant. The manifest's entity_id must be this key's identity_key_hash."""
    body = unsigned(manifest)
    validate_manifest(body)
    if body["entity_id"] != hexlower(key.public.key_hash()):
        raise NHEError("manifest.entity_id is not the identity key hash of the signing key")
    return {**body, SIG_METHOD_FIELD: METHOD_HYBRID, SIG_FIELD: key.sign(signed_content(body))}


def verify_manifest(manifest: dict, *, mac_key: bytes | None = None, public: HybridPublic | None = None) -> dict:
    """Verify a signed manifest. Exactly one of mac_key or public is supplied, and it must match the
    manifest's signature_method; any other combination is a refusal. Returns the manifest."""
    if not isinstance(manifest, dict):
        raise NHEError("manifest: must be a JSON object")
    method = manifest.get(SIG_METHOD_FIELD)
    if method not in METHODS:
        raise NHEError(f"manifest.signature_method {method!r} is not implemented here")
    if SIG_FIELD not in manifest:
        raise NHEError("manifest: unsigned")
    if (mac_key is None) == (public is None):
        raise NHEError("verify_manifest: supply exactly one of mac_key or public")
    content = signed_content(manifest)
    if method == METHOD_MAC:
        if mac_key is None:
            raise NHEError("manifest is MAC-signed but no per-entity key was supplied")
        tag = unhex(manifest[SIG_FIELD], 32, "manifest.signature")
        want = hmac.new(bytes(mac_key), content, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, want):
            raise NHEError("manifest MAC does not verify")
        return manifest
    if public is None:
        raise NHEError("manifest carries an asymmetric signature but no public key was supplied")
    if manifest["entity_id"] != hexlower(public.key_hash()):
        raise NHEError("manifest.entity_id is not the identity key hash of the registered public key")
    sig = manifest[SIG_FIELD]
    if not isinstance(sig, dict) or not public.verify(sig, content):
        raise NHEError("manifest signature does not verify")
    return manifest


# --------------------------------------------------------------------------- Section 5: tiers

def _pair(p, what):
    if not (isinstance(p, (tuple, list)) and len(p) == 2):
        raise NHEError(f"{what}: a permission is a (task type, subtype) pair")
    t, s = p
    return (_nonempty_str(t, f"{what} type"), _nonempty_str(s, f"{what} subtype"))


@dataclass(frozen=True)
class Tier:
    """One capability tier. A manifest meets the tier when every threshold holds: each named resource
    is declared and at least its minimum, each named capability is declared, and the summed declared
    inference throughput is at least min_tokens_per_second."""
    name: str
    permissions: frozenset                  # of (task_type, subtype)
    poll_interval_seconds: int
    min_resources: dict = field(default_factory=dict)
    required_capabilities: frozenset = frozenset()
    min_tokens_per_second: int = 0

    def __post_init__(self):
        _nonempty_str(self.name, "tier.name")
        if isinstance(self.poll_interval_seconds, bool) or not isinstance(self.poll_interval_seconds, int) \
                or self.poll_interval_seconds <= 0:
            raise NHEError("tier.poll_interval_seconds: must be a positive integer")
        object.__setattr__(self, "permissions",
                           frozenset(_pair(p, f"tier {self.name} permission") for p in self.permissions))
        for k, v in self.min_resources.items():
            _nonempty_str(k, "tier.min_resources key")
            _nonneg_int(v, f"tier.min_resources.{k}")
        object.__setattr__(self, "required_capabilities", frozenset(self.required_capabilities))
        for c in self.required_capabilities:
            _capability_name(c)
        _nonneg_int(self.min_tokens_per_second, "tier.min_tokens_per_second")

    def admits(self, manifest: dict, revoked: frozenset = frozenset()) -> bool:
        res = manifest["resources"]
        for k, need in self.min_resources.items():
            if k not in res or res[k] < need:       # an undeclared resource does not meet a threshold
                return False
        caps = declared_capabilities(manifest) - revoked
        if not self.required_capabilities <= caps:
            return False
        tps = sum(m["tokens_per_second"] for m in manifest["inference"]
                  if f"inference:{m['capability']}" not in revoked)
        return tps >= self.min_tokens_per_second


class TierPolicy:
    """Ordered tiers, highest first. A manifest is classified into the first tier it meets; one that
    meets none is unclassifiable and receives no permissions (Section 9: gating MUST fail closed)."""

    def __init__(self, tiers):
        tiers = tuple(tiers)
        if not tiers or not all(isinstance(t, Tier) for t in tiers):
            raise NHEError("tier policy: at least one Tier is required")
        names = [t.name for t in tiers]
        if len(set(names)) != len(names):
            raise NHEError("tier policy: tier names must be unique")
        self.tiers = tiers

    def tier(self, name: str) -> Tier:
        for t in self.tiers:
            if t.name == name:
                return t
        raise NHEError(f"tier {name!r} is not in this policy")

    def classify(self, manifest: dict, revoked: frozenset = frozenset()) -> Tier:
        validate_manifest(manifest)
        for t in self.tiers:
            if t.admits(manifest, revoked):
                return t
        raise NHEError("manifest is unclassifiable under this policy; no permissions are conferred")


@dataclass(frozen=True)
class ConstraintManifest:
    """Section 3 and Section 5: the capability manifest with its tier-derived permission matrix."""
    manifest: dict
    tier: str
    permission_matrix: frozenset

    def to_json(self) -> dict:
        return {"manifest": self.manifest, "tier": self.tier,
                "permission_matrix": [list(p) for p in sorted(self.permission_matrix)]}

    def canonical(self) -> bytes:
        return jcs(self.to_json())


def constrain(manifest: dict, policy: TierPolicy) -> ConstraintManifest:
    t = policy.classify(manifest)
    return ConstraintManifest(copy.deepcopy(manifest), t.name, t.permissions)


# --------------------------------------------------------------------------- Section 6: the handshake

@dataclass(frozen=True)
class RegistrationRequest:
    """Step 2 content. public_key (the identity key's wire form) selects the asymmetric variant."""
    manifest: dict
    public_key: bytes | None = None


@dataclass(frozen=True)
class Provisioning:
    """Step 3 content, returned once. key is None for the asymmetric variant."""
    entity_id: str
    key: bytes | None
    key_id: str
    namespace: str
    poll_interval_seconds: int
    provisional_tier: str


@dataclass
class Registration:
    """Step 6: the coordinator's record of a verified entity."""
    entity_id: str
    method: str
    key_id: str
    namespace: str
    constraint: ConstraintManifest
    registered_at: str
    status: str = "active"          # active, inactive, quarantined
    revoked_capabilities: frozenset = frozenset()

    def to_record(self) -> dict:
        return {"entity_id": self.entity_id, "signature_method": self.method, "key_id": self.key_id,
                "namespace": self.namespace, "tier": self.constraint.tier,
                "permission_matrix": [list(p) for p in sorted(self.constraint.permission_matrix)],
                "manifest": self.constraint.manifest, "registered_at": self.registered_at,
                "status": self.status, "revoked_capabilities": sorted(self.revoked_capabilities)}


@dataclass(frozen=True)
class Task:
    """Section 7: a proposed dispatch. requires names capabilities as action:<class> or inference:<name>."""
    type: str
    subtype: str
    requires: frozenset = frozenset()

    def __post_init__(self):
        _nonempty_str(self.type, "task.type")
        _nonempty_str(self.subtype, "task.subtype")
        if isinstance(self.requires, (str, bytes)):
            raise NHEError("task.requires: a set of capability names, not a string")
        object.__setattr__(self, "requires", frozenset(self.requires))
        for c in self.requires:
            _capability_name(c)


def _capability_name(c):
    ns, sep, name = _nonempty_str(c, "capability").partition(":")
    if not sep or ns not in CAPABILITY_NAMESPACES or not name:
        raise NHEError(f"capability {c!r}: must be action:<class> or inference:<capability>")
    return c


class Coordinator:
    """Steps 3, 5 and 6, dispatch gating and capability assurance. Holds no derived keys: step 5
    re-derives them from the master secret, as the draft requires."""

    def __init__(self, master_secret: bytes, policy: TierPolicy, *, namespace_root: str = "nhe",
                 require_non_repudiation: bool = False):
        if not isinstance(master_secret, (bytes, bytearray)) or len(master_secret) < MIN_MASTER_SECRET:
            raise NHEError(f"master secret: at least {MIN_MASTER_SECRET} octets are required")
        if not isinstance(policy, TierPolicy):
            raise NHEError("coordinator: a TierPolicy is required")
        self._master = bytes(master_secret)
        self.policy = policy
        self.namespace_root = _nonempty_str(namespace_root, "namespace_root")
        self.require_non_repudiation = require_non_repudiation
        self._pending: dict[str, tuple[dict, HybridPublic | None]] = {}
        self._issued: set[str] = set()
        self.registry: dict[str, Registration] = {}

    # step 3
    def provision(self, request: RegistrationRequest, *, channel_mutually_authenticated: bool) -> Provisioning:
        if channel_mutually_authenticated is not True:
            raise NHEError("step 2: registration requires a mutually authenticated transport (Section 9 MUST)")
        if not isinstance(request, RegistrationRequest):
            raise NHEError("step 2: not a RegistrationRequest")
        m = request.manifest
        if not isinstance(m, dict):
            raise NHEError("manifest: must be a JSON object")
        eid = m.get("entity_id")
        unhex(eid, 32, "manifest.entity_id")
        if eid in self._issued or eid in self.registry:
            raise NHEError("step 3: the per-entity key is returned once; this entity was already provisioned")
        public = None
        if request.public_key is not None:
            public = HybridPublic.from_bytes(request.public_key)
            if hexlower(public.key_hash()) != eid:
                raise NHEError("step 2: the registered public key is not bound to manifest.entity_id")
        elif self.require_non_repudiation:
            raise NHEError("Section 9: non-repudiation is required here; register an identity public key")
        if any(k in m for k in SIGNATURE_FIELDS):
            if public is None or m.get(SIG_METHOD_FIELD) != METHOD_HYBRID:
                raise NHEError("step 2: a manifest signed before step 3 must carry the registered key's signature")
            verify_manifest(m, public=public)
        body = copy.deepcopy(unsigned(m))
        tier = self.policy.classify(body)       # provisional, to calibrate the poll interval (step 3)
        self._issued.add(eid)
        self._pending[eid] = (body, public)
        ns = f"{self.namespace_root}/{eid}"
        if public is None:
            key = derive_entity_key(self._master, eid)
            return Provisioning(eid, key, mac_key_id(key), ns, tier.poll_interval_seconds, tier.name)
        return Provisioning(eid, None, eid, ns, tier.poll_interval_seconds, tier.name)

    # steps 5 and 6
    def complete(self, signed_manifest: dict) -> Registration:
        if not isinstance(signed_manifest, dict):
            raise NHEError("manifest: must be a JSON object")
        eid = signed_manifest.get("entity_id")
        if eid not in self._pending:
            raise NHEError("step 5: no pending registration for this entity")
        body, public = self._pending[eid]
        if jcs(unsigned(signed_manifest)) != jcs(body):
            raise NHEError("step 5: the re-signed manifest differs from the one registered at step 2")
        method = signed_manifest.get(SIG_METHOD_FIELD)
        if public is not None:
            if method != METHOD_HYBRID:
                raise NHEError("step 5: an identity public key was registered; only its signature is accepted")
            verify_manifest(signed_manifest, public=public)
            key_id = eid
        else:
            if self.require_non_repudiation:
                raise NHEError("Section 9: non-repudiation is required here; a MAC manifest is refused")
            if method != METHOD_MAC:
                raise NHEError("step 5: no public key was registered; only the derived-key MAC is accepted")
            key = derive_entity_key(self._master, eid)     # independently re-derived
            verify_manifest(signed_manifest, mac_key=key)
            key_id = mac_key_id(key)
        verified = copy.deepcopy(signed_manifest)
        tier = self.policy.classify(verified)
        reg = Registration(eid, method, key_id, f"{self.namespace_root}/{eid}",
                           ConstraintManifest(verified, tier.name, tier.permissions), now_rfc3339())
        del self._pending[eid]
        self.registry[eid] = reg
        return reg

    # Section 7: dispatch gating
    def gate(self, entity_id, task) -> None:
        """Raise NHEError unless the task may be enqueued to this entity. Never returns a default."""
        if not isinstance(task, Task):
            raise NHEError("gate: not a Task")
        reg = self.registry.get(entity_id) if isinstance(entity_id, str) else None
        if reg is None:
            raise NHEError("gate: unregistered entity receives no permissions")
        if reg.status != "active":
            raise NHEError(f"gate: entity is {reg.status}")
        if (task.type, task.subtype) not in reg.constraint.permission_matrix:
            raise NHEError(f"gate: {task.type}/{task.subtype} is outside tier {reg.constraint.tier}")
        caps = declared_capabilities(reg.constraint.manifest) - reg.revoked_capabilities
        missing = task.requires - caps
        if missing:
            raise NHEError(f"gate: required capabilities not declared: {sorted(missing)}")

    def permits(self, entity_id, task) -> bool:
        try:
            self.gate(entity_id, task)
            return True
        except Exception:       # anything that cannot be evaluated is a refusal
            return False

    def route(self, task, candidates) -> str:
        """Section 7: enqueue to the first candidate that passes the gate, else deny."""
        for eid in candidates:
            if self.permits(eid, task):
                return eid
        raise NHEError("dispatch denied: no candidate's tier and manifest permit this task")

    def set_active(self, entity_id: str, active: bool) -> None:
        reg = self._reg(entity_id)
        if reg.status == "quarantined" and active:
            raise NHEError("a quarantined entity is not reactivated by set_active; re-bootstrap it")
        reg.status = "active" if active else "inactive"

    # Section 7: capability assurance
    def record_assurance(self, entity_id: str, capability: str, passed: bool, *, on_fail: str = "demote") -> Registration:
        """Record the outcome of a spot-check against its oracle. A failed capability is revoked and the
        entity is reclassified (demote), or the entity is quarantined. A demotion that leaves the entity
        unclassifiable quarantines it."""
        reg = self._reg(entity_id)
        _capability_name(capability)
        if passed is True:
            return reg
        if passed is not False:
            raise NHEError("assurance result must be True or False")
        if on_fail not in ("demote", "quarantine"):
            raise NHEError(f"on_fail {on_fail!r}: must be demote or quarantine")
        reg.revoked_capabilities = reg.revoked_capabilities | {capability}
        if on_fail == "quarantine":
            reg.status = "quarantined"
            return reg
        try:
            t = self.policy.classify(reg.constraint.manifest, reg.revoked_capabilities)
        except NHEError:
            reg.status = "quarantined"
            return reg
        reg.constraint = ConstraintManifest(reg.constraint.manifest, t.name, t.permissions)
        return reg

    def _reg(self, entity_id) -> Registration:
        reg = self.registry.get(entity_id) if isinstance(entity_id, str) else None
        if reg is None:
            raise NHEError("unregistered entity")
        return reg
