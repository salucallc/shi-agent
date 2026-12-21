# NHE Identity in shi-agent

Module: `shi_agent/nhe/identity.py`. Tests: `tests/test_nhe_identity.py`.
Authority: `specs/draft-ruvalcaba-nhe-identity-00.txt` (revision -00, 11 August 2026). Section numbers
below are that draft's.

## 1. What is implemented

**Section 4.1, record structure.** `IdentityRecord` holds the five members `identity_key_hash`,
`profile_hash`, `prior_record_hash`, `timestamp` and `signature`. `canonical()` emits them as a JSON
object in exactly the order the draft shows, binary members as lowercase hexadecimal, values in RFC 8785
form, no whitespace. `record_hash()` is SHA3-256 over that. `from_canonical()` parses a transported record
and refuses anything that is not byte-identical to its own canonical form (wrong order, whitespace,
duplicate or extra members, uppercase hex). The tests take the member order from the draft text itself.

**Section 4.2, genesis and linkage.** `genesis()` writes the sentinel of 32 zero octets as
`prior_record_hash` (the tests extract the sentinel from the draft text). `append()` links a new record
to the SHA3-256 of its predecessor's canonical serialization; a configuration change is a new record with
a new `profile_hash` under the same key. `find_forks()` reports every pair of distinct records sharing one
`(identity_key_hash, prior_record_hash)` pair.

**Section 4.3, verification.** `verify_chain()` walks the records once in insertion order and, for each,
checks (a) the signature against the identity public key, (b) the linkage to its predecessor (or the
sentinel for the first record), and then (c) the no-fork property over the presented records together
with any `observed` records the verifier holds. Each step is O(1) per record, so the whole is O(n).
`checkpoint=` starts verification from a trusted record hash instead of genesis.

**Section 5, proof of control.** `ProofOfControlVerifier.issue()` produces a `Challenge` of a 32-octet
nonce from `secrets.token_bytes` and a strictly increasing counter. `prove_control()` signs the challenge
together with the current record's `prior_record_hash`. `ProofOfControlVerifier.verify()` accepts only a
response to a challenge it issued and has not consumed, with a matching nonce, a counter above every
counter it has already accepted, a valid and unrevoked chain, a `prior_record_hash` equal to the chain
head's, and a signature that verifies against the identity public key committed by the chain.

**Section 6, capability attestation (optional).** Implemented with a salted-leaf Merkle commitment.
`ProfileCommitment` turns a profile into one leaf per capability plus one leaf for the rest of the
profile, each with its own 32-octet random salt; leaves are ordered by leaf hash and combined with the
RFC 9162 Merkle Tree Hash, using SHA3-256 and the 0x00 / 0x01 leaf and node prefixes. The root is the
`profile_hash` placed in the identity record. `attest()` reveals one capability name, its salt and its
inclusion path. `verify_capability()` verifies the chain (refusing a revoked identity), requires the
attested `profile_hash` to be the one in the chain's current identity-signed record, and checks inclusion
with the RFC 9162 section 2.1.3.2 algorithm. The proof is verifiable against the identity public key
because that key signed the record that commits the root.

**Section 8, agility.** Only the suites in `common.SUITES` (today `ed25519+ml-dsa-65`, both halves
required) are accepted; a record or response naming any other suite is refused, never skipped.

**Section 9, revocation.** `revoke()` appends a terminal record signed by an operator key. The verifier
names the operator keys it honours (`operators=`, a required argument). `verify_chain()` raises
`IdentityRevoked` for a revoked chain; `inspect_chain()` returns the same checks with `revoked=True` for
auditors. A record after a revocation record is refused. Proof of control and capability attestation both
refuse a revoked identity regardless of an otherwise valid chain and signature.

## 2. Where the draft is silent: the choices made

- **Signing input (4.1).** The draft says the signature is "over the above" without defining the bytes.
  Choice: the canonical form of the first four members, in the same fixed order and encoding as the
  record. No domain-separation prefix is added, because the draft defines the input as those members.
- **Member order versus RFC 8785 (4.1).** The suite-wide canonical form in `common.py` is RFC 8785, which
  sorts members. Section 4.1 says members appear "in the fixed order shown", which is not sorted. Choice:
  follow section 4.1 for the record's top level; values (including the nested signature object) use
  RFC 8785.
- **Signature encoding (4.1, 8).** A hybrid signature has two parts and must name its suite. Choice: the
  `signature` member is an object `{suite, ed25519, ml-dsa-65}` with hex values, as `common.HybridKey`
  produces.
- **Which digest for identity_key_hash and profile_hash (3).** The draft names SHA3-256 only for linkage.
  Choice: SHA3-256 for both. `identity_key_hash` follows `common.HybridPublic.key_hash()`.
- **What the profile digest is over (3, 6).** Two options are offered: `profile_digest()` is SHA3-256 over
  the RFC 8785 form of the profile, and `ProfileCommitment` is the salted Merkle root. Only the second
  supports section 6, and only the second hides a guessable profile from a dictionary attack on its digest.
- **Profile shape (6).** The draft does not define a configuration profile. Choice: a JSON object whose
  `capabilities` member is a list of distinct non-empty strings; every other member is "the remainder".
- **How the public key reaches the verifier (4.3).** Records carry only the key hash. Choice: the caller
  supplies the `HybridPublic`; the verifier refuses if its hash differs from any record's.
- **Timestamps across records (4.1).** Not ordered by the draft. Choice: non-decreasing; a record earlier
  than its predecessor is refused. Equal timestamps are allowed.
- **Checkpoint (4.3).** Not defined. Choice: the 32-octet hash of a trusted record; the first presented
  record must link to it. The zero sentinel is refused as a checkpoint (use genesis verification).
- **Chain that stops short (4.3, 9).** Choice: if an `observed` record extends the presented head, the
  chain is refused as not current, or reported revoked if that record is a valid revocation.
- **Freshness counter (5, 11).** The draft does not say who keeps it or its scope. Choice: the verifier
  issues it, one sequence per verifier instance, and accepts a response only if its counter is above every
  counter accepted so far. Consequence: if two challenges are outstanding and the newer is answered first,
  the older is refused. Each challenge is consumed on first presentation, success or not. State is in
  memory; persist `next_counter` across restarts.
- **Challenge expiry (5).** Not specified and not implemented; the counter and one-shot consumption are
  the replay defence.
- **Proof signing input (5).** Choice: RFC 8785 form of `{purpose, identity_key_hash, nonce, counter,
  prior_record_hash}` with `purpose` = `draft-ruvalcaba-nhe-identity-00/proof-of-control`, so a proof can
  never be mistaken for a record signature.
- **How a revocation record is marked (9).** The record tuple has no member for it. Choice: keep the
  five-member tuple and set `profile_hash` to SHA3-256 of the RFC 8785 statement `{type, scope,
  identity_key_hash, operator_key_hash}`, with `type` = `draft-ruvalcaba-nhe-identity-00/revocation`. A
  verifier holding the operator key recomputes the marker, so no extra member or transported preimage is
  needed. A marker signed by the entity itself is refused. A revocation by an operator the verifier does
  not honour cannot be evaluated, so the chain is refused.
- **Revocation scope (9).** "The identity or a key." Both `identity` and `key` are recorded distinctly
  for audit; with one identity key per chain their effect is the same.
- **High-value actions without revocation status (11).** Choice: `verify()` takes required
  `high_value` and `revocation_status_known` arguments and refuses the first without the second; only the
  caller knows whether its `observed` set is authoritative.
- **Capability attestation freshness (6).** The attestation carries no signature of its own: the
  identity key already signed the record that commits the root. Liveness is section 5's job; a relying
  party that wants both runs a proof of control in the same exchange.

## 3. Deferred or not implemented

- **Section 7, hardware-rooted genesis attestation.** Not implemented. shi-agent is a software-only
  entity with no device root secret, manufacturer certificate or content-addressable registry, so the
  profile has nothing to bind to. Faking it in software would claim a hardware property that does not hold.
- **Section 10, wire format.** Deferred by the draft to -01. The JSON form here is a stand-in for
  transport and testing, not a claim about the -01 encoding.
- **Section 12, registries.** None exist yet; the accepted suite list is a constant in `common.py`.
- **Key hierarchy or key rotation.** The architecture draft (section 4.1) mentions "a long-term key (or
  key hierarchy)"; this draft defines identity as one key, so rotation is not implemented.
- **Revocation registry status (9).** Only the chain-event form is implemented; the registry form belongs
  to the hardware profile.
- **Capability-count hiding (6).** The attestation reveals the tree size, so the number of capabilities
  is visible. Padding with dummy leaves would hide it and is not done.

## 4. Possible inconsistencies in the draft, as review input for -01

1. **Section 4.1 against the suite canonical form.** "Object members in the fixed order shown" is not
   RFC 8785 order, and the record is described both as an "ordered tuple" and as an object. One canonical
   rule should be named.
2. **Section 4.1 signing input.** "Signature over the above" leaves the signed bytes undefined.
3. **Section 9 against section 4.3 (a).** Section 4.3 verifies every record's signature against the
   identity public key; section 9 adds a record signed under operator authority. The verification
   procedure needs a branch for it, and the record tuple needs a way to mark it.
4. **Section 9 against section 1 and section 11.** Revocation as a chain event is presented by the entity
   being revoked, which can withhold the last record. Section 1 says no registration authority is needed
   in the base case, yet section 11 requires revocation status for high-value actions. Some authoritative
   source of the current head appears necessary.
5. **Section 5 binding.** The proof binds the current record's `prior_record_hash`, not the current
   record's own hash, so it does not bind the current `profile_hash`, and for a genesis-only chain it binds
   only the zero sentinel. Binding the hash of the current record would be stronger.
6. **Section 5 against section 11.** Section 5 asks that the counter "has not been seen before"; section 11
   asks for "monotonic freshness". These differ when challenges complete out of order.
7. **Section 3.** Neither `identity_key_hash` nor `profile_hash` names a digest; section 8 names SHA3-256
   only for linkage, and section 12's hash registry is for "chain-linkage digests" only.
8. **Section 6.** A proof "verifiable against the committed identity and profile digest" is only possible
   if the profile digest is itself a commitment that supports selective disclosure. A plain hash of the
   profile, which section 3 suggests, cannot support it. The draft should say so.
9. **Section 4.2 and section 4.3 (c).** In a single linearly linked list the no-fork check is implied by
   the linkage check; it only has force against records the verifier learns from elsewhere. The draft does
   not say where those come from.
10. **References.** The informative reference to HCTP cites -00 while -01 exists; RFC 9334 is listed but
    not cited in the text.
