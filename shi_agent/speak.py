# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""speak.py - an entity speaking the NHE suite: the binding between a shi-agent home and shi_agent/nhe.

Every entity born from this version is enrolled at genesis; an older entity is enrolled by its DRI with
`shi-agent nhe enroll`. Enrolment creates, under <home>/nhe/:

  identity.seeds      the entity's NHE identity key (ed25519+ml-dsa-65), kept like keys/operating.pem:
                      the entity must be able to sign unattended.
  operator.sealed     the DRI's NHE operator key, sealed with the DRI passphrase (scrypt + AES-256-GCM).
                      It signs one thing: revocation, which is termination (identity-00 section 9).
  identity.json       the identity chain (identity-00 section 4). A record is appended whenever the DRI
                      signs a change to code or charter, so the configuration lineage is the amendments.
  manifest.json       the signed capability manifest (bootstrap-00 section 4), re-signed on each record.
  audit.jsonl         the reasoning-audit chain (audit-00): one entry per model call, one per action.
  memory.json         DRI-vouched memories as content-addressed records (memory-00 Part I).
  authz.key, authz.db the action-token key and the single-use store (authz-00 sections 5 and 7).

The anchor of trust is shi-agent's own signed chain: enrolment writes an `nhe` block signed by the DRI
that names both public keys and the genesis record, so a swapped file is caught by the boot gate.

What the entity does NOT do, by the suite's own framing (arch-00 section 2): nothing here asserts that
the entity is alive, sentient or a person. The identity is a key commitment and a configuration lineage.
"""
from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .nhe import audit as nhe_audit
from .nhe import authz as nhe_authz
from .nhe import bootstrap as nhe_boot
from .nhe import identity as nhe_id
from .nhe import hctp as nhe_hctp
from .nhe import memory as nhe_mem
from .nhe.common import HybridKey, HybridPublic, NHEError, hexlower

DIR = "nhe"
TIER_POLICY = nhe_boot.TierPolicy([nhe_boot.Tier(
    name="conversational",
    permissions=frozenset({("converse", "reply"), ("propose", "action")}),
    poll_interval_seconds=60,
    required_capabilities=frozenset({"inference:reply", "inference:review"}),
)])
# Every proposal is supervised: the DRI approves each one. Nothing runs on its own until the DRI decides
# the graduated-autonomy thresholds; config may only narrow this, never widen it.
AUTHZ_POLICY = nhe_authz.SensitivityPolicy(
    {("dri", "proposal"): nhe_authz.MODERATE},
    {nhe_authz.LOW: nhe_authz.SUPERVISED, nhe_authz.MODERATE: nhe_authz.SUPERVISED,
     nhe_authz.HIGH: nhe_authz.SUPERVISED, nhe_authz.CRITICAL: nhe_authz.SUPERVISED})


def nhe_dir(home: Path) -> Path:
    return Path(home) / DIR


def enrolled(home: Path) -> bool:
    return (nhe_dir(home) / "identity.json").exists()


# --------------------------------------------------------------------------- key storage

def _write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _seeds_blob(key: HybridKey) -> bytes:
    ed, pq = key.seeds()
    return json.dumps({"suite": "ed25519+ml-dsa-65", "ed25519": ed.hex(), "ml-dsa-65": pq.hex()}).encode()


def _key_from_blob(b: bytes) -> HybridKey:
    d = json.loads(b)
    return HybridKey.from_seeds(bytes.fromhex(d["ed25519"]), bytes.fromhex(d["ml-dsa-65"]))


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())


def seal_key(key: HybridKey, passphrase: str, path: Path) -> None:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    ct = AESGCM(_kdf(passphrase, salt)).encrypt(nonce, _seeds_blob(key), b"shi-agent nhe operator key")
    _write_new(path, json.dumps({"kdf": "scrypt-n32768-r8-p1", "salt": salt.hex(), "nonce": nonce.hex(),
                                 "ct": ct.hex()}).encode())


def open_sealed_key(path: Path, passphrase: str) -> HybridKey:
    d = json.loads(Path(path).read_bytes())
    try:
        blob = AESGCM(_kdf(passphrase, bytes.fromhex(d["salt"]))).decrypt(
            bytes.fromhex(d["nonce"]), bytes.fromhex(d["ct"]), b"shi-agent nhe operator key")
    except Exception:
        raise ValueError("wrong passphrase for the NHE operator key") from None
    return _key_from_blob(blob)


def entity_key(home: Path) -> HybridKey:
    return _key_from_blob((nhe_dir(home) / "identity.seeds").read_bytes())


# --------------------------------------------------------------------------- the profile and its records

def profile(genesis_payload: dict, code_hash: str, charter_hash: str) -> dict:
    """The configuration profile identity-00 commits by digest: what the DRI last signed."""
    return {"entity": genesis_payload["entity"], "dri": genesis_payload["dri"],
            "constitution_hash": genesis_payload["constitution_hash"],
            "code_hash": code_hash, "charter_hash": charter_hash}


def signed_profile(chain) -> dict:
    """The profile as the signed chain states it now: genesis, then the latest amendments."""
    g = chain.genesis().payload
    code, charter = g["code_hash"], g["charter_hash"]
    for b in chain.blocks(kind="amend"):
        code = b.payload.get("code_hash", code)
        charter = b.payload.get("charter_hash", charter)
    return profile(g, code, charter)


def _records(home: Path) -> list:
    return [nhe_id.IdentityRecord.from_dict(d)
            for d in json.loads((nhe_dir(home) / "identity.json").read_text(encoding="utf-8"))]


def _save_records(home: Path, records: list) -> None:
    p = nhe_dir(home) / "identity.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps([r.to_dict() for r in records], indent=1), encoding="utf-8")
    os.replace(tmp, p)


def _manifest(key: HybridKey, models: list[dict]) -> dict:
    roles = {m.get("role", "both") for m in models}
    inference = [{"capability": "reply", "tokens_per_second": 0}] if roles & {"reply", "both"} else []
    if roles & {"review", "both"}:
        inference.append({"capability": "review", "tokens_per_second": 0})
    m = nhe_boot.build_manifest(
        hexlower(key.public.key_hash()), resources={},
        actions=[{"class": "reply", "physical": False}, {"class": "proposal", "physical": False}],
        inference=inference, network={"listens": False, "egress": "model endpoints only"})
    return nhe_boot.sign_manifest_hybrid(m, key)


def _write_manifest(home: Path, key: HybridKey, charter: dict) -> None:
    p = nhe_dir(home) / "manifest.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(_manifest(key, charter.get("models", [])), indent=1), encoding="utf-8")
    os.replace(tmp, p)


def enroll(home: Path, chain, dri_key, passphrase: str, charter: dict) -> dict:
    """Create the NHE identity, the operator key, genesis record and manifest, and anchor them with a
    DRI-signed `nhe` block. Refuses if already enrolled."""
    home = Path(home)
    if enrolled(home) or chain.count("nhe"):
        raise FileExistsError("this entity already speaks NHE; enrolment happens once")
    key, op = HybridKey.generate(), HybridKey.generate()
    _write_new(nhe_dir(home) / "identity.seeds", _seeds_blob(key))
    seal_key(op, passphrase, nhe_dir(home) / "operator.sealed")
    _write_new(nhe_dir(home) / "authz.key", secrets.token_bytes(32))
    prof = signed_profile(chain)
    g = nhe_id.genesis(key, nhe_id.profile_digest(prof))
    _save_records(home, [g])
    _write_manifest(home, key, charter)
    (nhe_dir(home) / "audit.jsonl").touch()
    (nhe_dir(home) / "memory.json").write_text("[]", encoding="utf-8")
    b = chain.append("nhe", {"event": "enroll", "identity_public": key.public.to_bytes().hex(),
                             "operator_public": op.public.to_bytes().hex(),
                             "identity_key_hash": hexlower(key.public.key_hash()),
                             "genesis_record": hexlower(g.record_hash()),
                             "drafts": ["nhe-arch-00", "nhe-identity-00", "nhe-audit-00", "nhe-memory-00",
                                        "nhe-bootstrap-00", "nhe-authz-00", "nhe-mesh-00", "hctp-01"]}, dri_key)
    return {"seq": b.seq, "identity_key_hash": hexlower(key.public.key_hash())}


def anchors(chain, dri_pub: str) -> tuple[HybridPublic, HybridPublic] | None:
    """The public keys enrolment bound, from the DRI-signed `nhe` block. Any `nhe` block not signed by
    the DRI is a refusal: only the DRI enrols and revokes."""
    blocks = chain.blocks(kind="nhe")
    if any(b.signer != dri_pub for b in blocks):
        raise NHEError("an nhe block is not signed by the DRI")
    b = blocks[0] if blocks else None
    if b is None or b.payload.get("event") != "enroll":
        return None
    return (HybridPublic.from_bytes(bytes.fromhex(b.payload["identity_public"])),
            HybridPublic.from_bytes(bytes.fromhex(b.payload["operator_public"])))


def after_amend(home: Path, chain, charter: dict) -> None:
    """The DRI signed a change: append an identity record for the new profile and re-sign the manifest."""
    if not enrolled(home):
        return
    key = entity_key(home)
    recs = _records(home)
    digest = nhe_id.profile_digest(signed_profile(chain))
    if recs[-1].profile_hash != digest:
        recs.append(nhe_id.append(key, recs[-1], digest))
        _save_records(home, recs)
    _write_manifest(home, key, charter)


def revoke(home: Path, chain, dri_key, passphrase: str, reason: str) -> dict:
    """Termination (arch-00 section 2, identity-00 section 9). Irreversible: no resume lifts it."""
    if not reason.strip():
        raise ValueError("a revocation needs a reason")
    op = open_sealed_key(nhe_dir(home) / "operator.sealed", passphrase)
    recs = _records(home)
    recs.append(nhe_id.revoke(op, recs[-1], scope="identity"))
    _save_records(home, recs)
    b = chain.append("nhe", {"event": "revoke", "reason": reason,
                             "record": hexlower(recs[-1].record_hash())}, dri_key)
    return {"seq": b.seq}


# --------------------------------------------------------------------------- audit (audit-00)

def _audit_entries(home: Path) -> list:
    p = nhe_dir(home) / "audit.jsonl"
    return [nhe_audit.AuditEntry.from_dict(json.loads(ln))
            for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


def audit_append(home: Path, request_id: str, capture_mode: str, content: bytes,
                 provider: str | None = None, model: str | None = None, token_count: int | None = None) -> None:
    """One hash-only entry: the content's digest and size are bound; the content itself stays in the
    entity's own signed chain, never in this file (audit-00 section 5, content-optional)."""
    key = entity_key(home)
    subject = nhe_audit.subject_id_for(key.public)
    entries = _audit_entries(home)
    prev = nhe_audit.entry_hash(entries[-1]) if entries else nhe_audit.genesis_anchor(subject)
    e = nhe_audit.AuditEntry(
        entry_index=len(entries), request_id=request_id, timestamp=nhe_audit.now_rfc3339_ns(),
        subject_id=subject, provider=provider, model=model, content_hash=nhe_audit.audit_hash(content),
        token_count=token_count, byte_count=len(content), tokenizer_id=None, capture_mode=capture_mode,
        content_mode="hash-only", prev_hash=prev).validate()
    with open(nhe_dir(home) / "audit.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(e.to_dict()) + "\n")


def audit_turn(home: Path, seq: int, payload: dict, models: list[dict]) -> None:
    """Section 7 cross-layer capture at the provider boundary: one reasoning entry per model call."""
    if not enrolled(home):
        return
    by_name = {m["name"]: m for m in models}
    texts = {"write": payload.get("first_draft") or payload.get("reply", ""),
             "revise": payload.get("reply", ""),
             "review": json.dumps((payload.get("readings") or [{}])[0], sort_keys=True),
             "review of the revision": json.dumps((payload.get("readings") or [{}, {}])[-1], sort_keys=True)}
    for i, s in enumerate(payload.get("trace") or []):
        if not s.get("model") or s["step"] not in texts:
            continue
        m = by_name.get(s["model"], {})
        usage = s.get("usage") or {}
        audit_append(home, f"block-{seq}.{i}", "reasoning", texts[s["step"]].encode("utf-8"),
                     provider=m.get("base_url"), model=m.get("model") or s["model"],
                     token_count=usage.get("total_tokens") if m.get("base_url") else None)


# --------------------------------------------------------------------------- memory (memory-00 Part I)

def _store(home: Path) -> nhe_mem.RecordStore:
    st = nhe_mem.RecordStore()
    for obj in json.loads((nhe_dir(home) / "memory.json").read_text(encoding="utf-8")):
        st.import_raw(obj)
    return st


def remember(home: Path, text: str) -> str | None:
    if not enrolled(home):
        return None
    st = _store(home)
    rec = st.write("text", text)
    p = nhe_dir(home) / "memory.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st.export(), indent=1), encoding="utf-8")
    os.replace(tmp, p)
    return rec.record_id


# --------------------------------------------------------------------------- authz (authz-00)

@dataclass
class _AppChannel:
    """The DRI's own screen: the app or the terminal shows the binding message itself."""
    name: str = "local"
    authenticated_delivery: bool = True

    def deliver(self, prompt) -> bool:
        return True


def _action(home: Path, proposal_seq: int, payload: dict) -> nhe_authz.Action:
    key = entity_key(home)
    return nhe_authz.Action(actor=hexlower(key.public.key_hash()), resource="dri", operation="proposal",
                            parameters={"proposal": proposal_seq, "action": str(payload.get("action")),
                                        "why": str(payload.get("why", ""))})


def shown_digest(home: Path, proposal_seq: int, payload: dict) -> str | None:
    """The parameter digest the DRI is shown before deciding; the credential binds this same value."""
    if not enrolled(home):
        return None
    return nhe_authz.parameter_digest(_action(home, proposal_seq, payload).parameters)


def authorize(home: Path, proposal_seq: int, payload: dict, dri_key, operating_key, dri_pub_hex: str,
              seen_digest: str | None) -> dict:
    """The DRI's approval, run through the authz-00 flow: the backchannel request, the DRI's signed
    answer over the digest, the single-use action token, and the intent-scoped credential signed by the
    entity's operating key. If the DRI was shown a digest, it must be the one being authorized."""
    action = _action(home, proposal_seq, payload)
    sensitivity, mode = AUTHZ_POLICY.classify(action)
    if mode != nhe_authz.SUPERVISED:
        raise NHEError(f"proposal mode {mode}: shi-agent supervises every action")
    digest = nhe_authz.parameter_digest(action.parameters)
    if seen_digest is not None and seen_digest != digest:
        raise nhe_authz.Refused("the proposal changed after you saw it: the digest differs")
    clock = nhe_authz.SystemClock()
    store = nhe_authz.SQLiteConsumptionStore(nhe_dir(home) / "authz.db")
    tokens = nhe_authz.ActionTokens((nhe_dir(home) / "authz.key").read_bytes(), store, clock)
    approver = nhe_authz.KeyApprover(f"dri:{dri_pub_hex[:16]}", bytes.fromhex(dri_pub_hex),
                                     lambda prompt: ("grant", dri_key))
    bc = nhe_authz.Backchannel(approver, [_AppChannel()], tokens, clock)
    prompt = bc.begin(action, sensitivity)
    approval = bc.complete(approver.decide(prompt), prompt.auth_req_id)
    cred = nhe_authz.CredentialIssuer(action.actor, operating_key, clock).issue(action, nhe_authz.SUPERVISED, approval)
    return {"credential": cred, "digest": digest, "auth_req_id": prompt.auth_req_id, "sensitivity": sensitivity}


def check_credential(home: Path, credential: str, proposal_seq: int, payload: dict, op_pub_hex: str,
                     chain=None, dri_pub: str | None = None) -> dict:
    """An enforcement point's check (authz-00 section 7), single use: a second check of the same
    credential is refused. The credential is signed by the operating key, which sits unencrypted on
    disk, so its signature alone does not prove the DRI approved: the chain must also hold a decision
    block, signed by the DRI, that approved this proposal and carries this exact credential."""
    if chain is None or not dri_pub:
        raise nhe_authz.Refused("no chain to check the DRI's approval against")
    approved = any(b.signer == dri_pub and b.payload.get("proposal") == proposal_seq
                   and b.payload.get("approved") is True
                   and (b.payload.get("nhe_authz") or {}).get("credential") == credential
                   for b in chain.blocks(kind="decision"))
    if not approved:
        raise nhe_authz.Refused("no DRI-signed approval in the chain carries this credential")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    action = _action(home, proposal_seq, payload)
    clock = nhe_authz.SystemClock()
    import hashlib
    raw = bytes.fromhex(op_pub_hex)
    kid = hashlib.sha256(raw).hexdigest()[:32]
    ep = nhe_authz.EnforcementPoint({kid: (action.actor, Ed25519PublicKey.from_public_bytes(raw))},
                                    nhe_authz.SQLiteConsumptionStore(nhe_dir(home) / "enforce.db"), clock)
    return ep.admit(credential, action)


# --------------------------------------------------------------------------- continuity (hctp-01)

def _summary(text: str) -> str:
    """A truncation, not a summary: hctp-01 section 8 leaves deterministic summarization open, so the
    entity sends the opening of the text, whitespace collapsed, cut at the 120 code-point limit."""
    t = " ".join(text.split())
    return t if len(t) <= nhe_hctp.MAX_SUMMARY_LEN else t[:nhe_hctp.MAX_SUMMARY_LEN - 3] + "..."


def hctp_turns(chain) -> list[tuple[str, str]]:
    """The conversation as (role, raw text) pairs, in chain order: what the HCTP blocks commit to."""
    out = []
    for b in chain.blocks(kind="turn"):
        out.append(("user", b.payload.get("user", "")))
        out.append(("assistant", b.payload.get("reply", "")))
    return out


def hctp_blocks(chain) -> list:
    return [nhe_hctp.make_block(i, role, text, _summary(text)) for i, (role, text) in enumerate(hctp_turns(chain))]


def hctp_root(chain) -> str:
    return nhe_hctp.root_over(hctp_blocks(chain)).hex()


def hctp_transfer(chain, deliver) -> dict:
    """Send the whole conversation over one HCTP session. deliver(sync_octets) returns the peer's ACK
    octets (or None, which is a timeout). Returns the final root and the count of SYNC units."""
    sender = nhe_hctp.Sender()
    for role, text in hctp_turns(chain):
        sender.originate(role, _summary(text), raw_text=text)
    unit, sent = sender.next_sync(), 0
    while unit is not None:
        sent += 1
        ack = deliver(unit)
        if ack is None:
            unit = sender.on_timeout()
            continue
        res = sender.on_ack(ack)
        if res.kind == "discarded":
            raise NHEError(f"hctp: peer ACK discarded: {res.reason}")
        unit = res.next_sync if getattr(res, "next_sync", None) else sender.next_sync()
    return {"root": sender.static_root.hex(), "syncs": sent, "blocks": len(hctp_turns(chain))}


# --------------------------------------------------------------------------- the boot gate

@dataclass
class NHEStatus:
    enrolled: bool
    checks: list           # of (name, ok: bool, detail)
    identity_key_hash: str | None = None
    records: int = 0
    revoked: bool = False
    audit_entries: int = 0
    memories: int = 0
    tier: str | None = None


def status(home: Path, chain) -> NHEStatus:
    """Verify everything the entity claims under NHE. Any failure is a failed check, never a pass."""
    home = Path(home)
    try:
        a = anchors(chain, chain.genesis().payload["dri_pubkey"])
    except NHEError as exc:
        return NHEStatus(False, [("nhe identity", False, str(exc))])
    if a is None:
        return NHEStatus(False, [("nhe identity", False, "not enrolled: the DRI runs `shi-agent nhe enroll`")])
    pub, op = a
    st = NHEStatus(True, [], identity_key_hash=hexlower(pub.key_hash()))
    try:
        recs = _records(home)
        st.records = len(recs)
        view = nhe_id.inspect_chain(recs, pub, operators=[op])
        st.revoked = view.revoked
        if view.revoked:
            st.checks.append(("nhe identity", False, "revoked by the DRI: this entity is terminated"))
        elif recs[-1].profile_hash != nhe_id.profile_digest(signed_profile(chain)):
            st.checks.append(("nhe identity", False, "the identity chain's profile is not what the DRI last "
                              "signed (run `shi-agent amend` to record the change)"))
        else:
            st.checks.append(("nhe identity", True, f"{len(recs)} record{'s verify' if len(recs) != 1 else ' verifies'}; key hash "
                              f"{st.identity_key_hash[:16]}..."))
    except (NHEError, OSError, ValueError, KeyError) as exc:
        st.checks.append(("nhe identity", False, f"cannot verify: {exc}"))
    try:
        m = json.loads((nhe_dir(home) / "manifest.json").read_text(encoding="utf-8"))
        nhe_boot.verify_manifest(m, public=pub)
        if m["entity_id"] != st.identity_key_hash:
            raise NHEError("manifest names another identity")
        st.tier = nhe_boot.constrain(m, TIER_POLICY).tier
        st.checks.append(("nhe manifest", True, f"signed; tier {st.tier}"))
    except (NHEError, OSError, ValueError, KeyError) as exc:
        st.checks.append(("nhe manifest", False, f"cannot verify: {exc}"))
    try:
        entries = _audit_entries(home)
        if any(e.subject_id != st.identity_key_hash for e in entries):
            raise NHEError("an entry names another subject")
        if entries:
            nhe_audit.verify_range(entries)
        st.audit_entries = len(entries)
        st.checks.append(("nhe audit", True, f"{len(entries)} entr{'ies' if len(entries) != 1 else 'y'} linked from the identity anchor"))
    except (NHEError, OSError, ValueError, KeyError) as exc:
        st.checks.append(("nhe audit", False, f"cannot verify: {exc}"))
    try:
        store = _store(home)
        bad = [rid for rid in list(store._records) if nhe_mem.localize(store, rid).verdict != "intact"]
        st.memories = len(store._records)
        st.checks.append(("nhe memory", not bad, f"{st.memories} record{'s' if st.memories != 1 else ''} intact" if not bad
                          else f"{len(bad)} record(s) fail validation"))
    except (NHEError, OSError, ValueError, KeyError) as exc:
        st.checks.append(("nhe memory", False, f"cannot verify: {exc}"))
    return st
