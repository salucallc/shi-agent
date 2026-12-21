# NHE Constrained Bootstrap: implementation notes

Document: draft-ruvalcaba-nhe-bootstrap-00 (specs/draft-ruvalcaba-nhe-bootstrap-00.txt).
Module: `shi_agent/nhe/bootstrap.py`. Tests: `tests/test_nhe_bootstrap.py`.

The module is a pure library. It makes no network calls, opens no transport and holds no TLS state.
Every step the draft binds to the transport is represented as data, and the caller asserts what the
transport established. Anything that cannot be evaluated raises `NHEError`; nothing defaults.

## 1. What is implemented, section by section

**Section 4, the capability manifest.** `validate_manifest` requires the five things the draft says a
manifest declares "at least": `entity_id` (the identity-bound identifier), `resources` (computational
resources), `actions` (classes of action, each marked physical or not), `inference` (local inference
capabilities with measured throughput) and `network` (network characteristics). Extra fields are
accepted, because the draft says the fields are extensible, and they are covered by the signature.
`build_manifest` assembles one from introspection results (handshake step 1).

The manifest is signed over its canonical serialization, RFC 8785 through the shared `jcs` in
`common.py`, with the `signature` and `signature_method` fields excluded (`signed_content`). Both
variants the draft allows are implemented:

- `hmac-sha256`: a MAC under the coordinator-derived per-entity key (`sign_manifest_mac`).
- `ed25519+ml-dsa-65`: the shared hybrid suite under the entity's own identity key
  (`sign_manifest_hybrid`), the variant Section 9 requires where non-repudiation is needed.

`verify_manifest` takes exactly one of a MAC key or a public key, and refuses if the key kind does not
match the manifest's declared method.

**Section 5, tiers and the permission matrix.** A `Tier` holds a name, a permission matrix (a set of
task type and subtype pairs), a poll interval, and quantitative thresholds: minimum values for named
resources, a set of required capabilities, and a minimum summed inference throughput. A `TierPolicy`
is an ordered list of tiers, highest first; `classify` returns the first tier whose thresholds all
hold. `constrain` and `ConstraintManifest` pair the manifest with the tier's matrix, which is the
draft's constraint manifest.

**Section 6, the handshake**, as data structures and a `Coordinator`:

| Step | Who | Here |
|---|---|---|
| 1 | entity | `build_manifest` |
| 2 | entity | `RegistrationRequest`, passed to `Coordinator.provision` with `channel_mutually_authenticated` |
| 3 | coordinator | `Coordinator.provision` returns a `Provisioning`: key, key id, namespace, poll interval |
| 4 | entity | `sign_manifest_mac` or `sign_manifest_hybrid` |
| 5 | coordinator | `Coordinator.complete` re-derives the key or uses the registered public key, and verifies |
| 6 | coordinator | `Coordinator.complete` stores a `Registration` with manifest, tier and key id |

`HANDSHAKE_STEPS` lists the six steps; a test extracts the numbered steps from the draft text and
checks they match.

**Section 6 step 3, key derivation.** `derive_entity_key` is HKDF with SHA-256 (RFC 5869), 32 octets.
The test recomputes it from RFC 5869 section 2 with `hmac` alone, not with the library under test.
The coordinator never stores a derived key: step 5 derives it again from the master secret, as the
draft's "independently re-deriving" asks.

**Section 7, dispatch gating.** `Coordinator.gate` raises unless all three conditions the draft
lists hold: the task's type and subtype are in the entity's permission matrix, every capability the
task requires is declared in the verified manifest (and not revoked by a failed assurance check), and
the entity is active. `permits` turns any exception into False. `route` picks the first candidate
that passes, which is the draft's rerouting, and otherwise raises a denial.

**Section 7, capability assurance.** The test task and the oracle comparison need a live entity, so
they belong to the caller. `record_assurance` takes the outcome: a failed capability is revoked and
the entity is reclassified without it (demotion), or the entity is quarantined. A demotion that leaves
the entity in no tier quarantines it.

**Section 9.** Gating fails closed: an unregistered, inactive, quarantined or unclassifiable entity
receives no permissions, and an unclassifiable manifest is refused at step 3, before any key is
issued. `require_non_repudiation=True` on the coordinator refuses the MAC variant at step 2 and at
step 5. The same `jcs` function canonicalizes at signing and at verification.

## 2. Where the draft is silent or ambiguous, and the choice made

1. **Field names** (Section 4). The draft names the content but not the fields. Chosen:
   `entity_id`, `resources`, `actions`, `inference`, `network`, `signature`, `signature_method`.
   The draft's "signature-method" becomes `signature_method` to match the identity draft's
   underscore style.
2. **The identity-bound identifier** (Section 4, Section 2). Chosen: the identity key hash from
   draft-ruvalcaba-nhe-identity-00 section 3, 64 lowercase hex characters (SHA3-256 of the public
   key's wire form). That document calls it "the stable identifier for the entity". For the asymmetric
   variant the coordinator checks that the registered public key hashes to `entity_id`; for the MAC
   variant it can only check the format.
3. **Shapes of the enumerations** (Section 4). `resources` is an object of name to non-negative
   integer, because thresholds need numbers and the shared canonical form refuses floats. `actions` is
   an array of `{"class", "physical"}` with `physical` required, so an entity cannot leave the safety
   relevant fact unstated. `inference` is an array of `{"capability", "tokens_per_second"}`, an integer.
   `network` is an object with free content. Duplicate classes or capabilities are refused.
4. **Signature method identifiers** (Section 4). `hmac-sha256` and `ed25519+ml-dsa-65`. The MAC value
   is lowercase hex; the hybrid value is the shared suite's signature object.
5. **HKDF parameters** (Section 6 step 3). The draft says "for example by an HKDF from the entity's
   identity-bound identifier". An HKDF keyed only by a public identifier gives a key anyone can derive,
   so the input keying material is a coordinator master secret of at least 32 octets; the identifier
   enters through `info`, prefixed by a fixed label; the salt is the draft name. Hash SHA-256, output
   32 octets.
6. **Key identifier** (Section 6 step 6). For the MAC variant, SHA3-256 over a label and the derived
   key, so the registry names the key without holding it. For the asymmetric variant, the identity key
   hash.
7. **Namespace and poll interval** (Section 6 step 3). The namespace is `<root>/<entity_id>`, with
   root `nhe` by default. The poll interval is a positive integer number of seconds carried by each
   tier.
8. **The tier is needed at step 3 but the manifest is verified only at step 5.** Step 3 computes a
   provisional tier from the step 2 manifest to choose the poll interval. Step 5 refuses a re-signed
   manifest whose content differs from the step 2 manifest, so the tier recorded at step 6 is computed
   from the same content, now verified.
9. **"Returned once"** (Section 6 step 3). A second registration for an identifier already provisioned
   or registered is refused. Re-bootstrap after quarantine needs an operator action outside this module.
10. **Asymmetric variant and the derived key.** When a public key is registered, no MAC key is issued,
    and step 5 accepts only that key's signature. This also blocks a downgrade to the MAC variant.
11. **A manifest signed before step 3.** Accepted only if it carries a valid signature by the
    registered identity key; a MAC-signed manifest at step 2 is refused, since no key exists yet.
12. **Tier thresholds** (Section 5). The draft names no thresholds. They are policy data. An
    undeclared resource does not meet a threshold on it; it is never read as zero.
13. **Permission matrix entries** (Section 5). Exact type and subtype pairs, with no wildcards, since a
    wildcard would widen authority.
14. **Task requirements** (Section 7). A task names required capabilities as `action:<class>` or
    `inference:<capability>`. Any other namespace is refused.
15. **Demote or quarantine** (Section 7). The draft names both without saying which; the caller
    chooses per failure, demotion by default, with quarantine where nothing remains.

## 3. Deferred or not implemented

- **The mutually authenticated transport** (steps 2 and 3, Section 9 MUST). Not implemented. The caller
  passes `channel_mutually_authenticated=True` only when its transport established it; any other value
  is a refusal. Delivering the key "once, over the channel" is likewise the transport's job.
- **Wire encodings** (Section 8). Deferred by the draft to -01. The data structures here are not a wire
  format.
- **Introspection itself** (step 1). Measuring resources and inference throughput is the entity
  runtime's job; this module validates and signs what it reports. Completeness and honesty of a
  self-report cannot be checked here, which is why assurance exists.
- **Running assurance tests** (Section 7 SHOULD). Dispatching the test task and judging it against an
  oracle need a live entity; only the result is recorded.
- **Hardware-rooted attestation** (Section 9, identity-00 section 7). Not implemented.
- **Persistence.** The coordinator's registry is in memory.
- **IANA registries** (Section 10). None requested by the draft.

## 4. Possible inconsistencies, as review input for -01

1. **Tier before verification.** Step 3 calibrates the poll interval "to the entity's tier", but the
   tier can only be computed from a manifest that is verified at step 5. The draft should say whether
   step 3 uses an unverified manifest and how step 6 reconciles a different one.
2. **"Whose public half is registered (Section 6)".** Section 4 points to Section 6 for registering an
   entity public key, but no step in Section 6 carries a public key. Step 2 should say it may.
3. **HKDF from a public identifier.** Step 3 derives the key "from the entity's identity-bound
   identifier" and calls this "certificate-less identity". If the identifier is the only input, anyone
   who knows it can derive the key. The draft should name a coordinator secret as the keying material.
4. **Which identifier.** Section 2 binds the manifest key to the NHE identity, where the identifier is
   a hash of a public key; Section 9 speaks of "an identifier derived from semi-public attributes",
   which reads like a hardware fingerprint. The two should be reconciled.
5. **Step 4 "re-signs".** Section 3 defines the manifest as "signed by the entity", but in the MAC
   variant the entity has no key before step 3, so the step 1 manifest cannot be signed. Step 1 should
   allow an unsigned manifest.
6. **Section 8 versus the abstract.** Section 8 says the canonical serialization is fixed by this
   revision, while the abstract defers the wire encoding. Both can hold, but field names are part of
   the canonical bytes, and the draft names none, so two implementations cannot yet produce the same
   signed input. Field names belong in -01 even before the message encodings.
7. **Signature field naming.** "signature-method" (Section 4) is written in a style different from the
   identity draft's underscore fields.
