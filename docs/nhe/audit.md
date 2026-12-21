# NHE Reasoning-Audit Log (draft-ruvalcaba-nhe-audit-00)

Module: `shi_agent/nhe/audit.py`. Tests: `tests/test_nhe_audit.py`.

The draft text in `specs/draft-ruvalcaba-nhe-audit-00.txt` is the authority. Section numbers below are
that draft's.

## 1. What is implemented

**Section 4.1, the entry.** `AuditEntry` carries exactly the thirteen fields the draft lists, in the
draft's order: entry_index, request_id, timestamp, subject_id, provider, model, content_hash,
token_count, byte_count, tokenizer_id, capture_mode, content_mode, prev_hash. A test reads the field
list out of the draft text and compares it with the module's, so the two cannot drift. No other field
is bound. `entry_hash = HASH(CANON(entry))`. A test changes each bound field in turn and confirms
verification fails. Nullable fields (provider, model, token_count, tokenizer_id) may be absent;
byte_count is always present. capture_mode is `reasoning` or `action`, content_mode is `full`,
`hash-only` or `none`; anything else is refused.

**Section 4.2, CANON.** Every field is an 8-octet big-endian length followed by its payload. Integers
are fixed 8-octet big-endian values. Strings are UTF-8. Digests are their raw octets. An absent field
is the length 0xFFFFFFFFFFFFFFFF with no payload, which never equals a present empty value (length 0).
The sentinel value in the code is checked against the value read from the draft text. Tests show that
a null and an empty string hash differently, and that ("ab","c") and ("a","bc") encode differently.
The entry hash is recomputed in the tests with `hashlib` and `struct` directly, not through the module.

**Section 4.3, genesis, linkage, verification.** The genesis entry's prev_hash is
`HASH(CANON(subject_id))`, where CANON of the single field is its length prefix and UTF-8 octets.
Every later prev_hash must equal the predecessor's entry hash. `verify_range` recomputes every entry
hash, checks every link, checks indices are consecutive and that every entry has the same subject, and
special-cases the start: a range from index 0 is checked against the genesis anchor; a range from any
other index needs a caller-provided anchor and is refused without one. `AuditChain.append` is the
single writer: it holds a lock across reading the head, building, linking and storing the entry, and
accepts `expected_head` as a compare-and-set, refused (never retried) when the head has moved. A
threaded test with a widened race window shows the lock is what keeps the chain unforked.

**Section 5, content and retention.** Content never enters the chain; only content_hash (HASH of the
raw content octets) and byte_count do. `full` stores the content, sealed; `hash-only` binds the digest
and keeps nothing; `none` binds no digest and keeps nothing. `AuditChain.redact` deletes stored content
and touches no bound field, so the chain still verifies to the same head afterwards; a test also shows
that removing a bound field instead breaks verification, as Section 10 requires. Stored content is
sealed by `ContentVault` with AES-256-GCM (`AESGCM` from `cryptography`), using the entry hash as
associated data, so ciphertext moved to another entry fails to open. On read the plaintext is also
checked against the bound content_hash.

Nonce uniqueness (the Section 5 MUST) is met with the first of the draft's two options: random 96-bit
nonces under a per-key record cap, after which sealing is refused until `rotate()` is called. The cap
defaults to the NIST SP 800-38D section 8.3 limit for random IVs, 2^32 invocations, and may only be
set lower, never higher.

**Section 6, prove-without-exposing.** Proof access and content access are separate grants per
principal (`grant`, `revoke`). `prove` needs the proof scope only; `read_content` needs the content
scope only; neither implies the other. `prove` returns an `InclusionProof`: the metadata of the target
entry's predecessor (or the genesis) through the current head, never any content. `verify_proof`
recomputes every hash and link from there to the head and refuses unless the head is one the verifier
trusts, given either as a head hash obtained out of band or as a signed head plus the subject's
public key.

**Section 10, authorship.** `AuditChain.sign_head` signs the chain head with the subject's identity
key (the hybrid ed25519+ml-dsa-65 suite of `common.py`); it refuses any other key. `verify_head`
requires that the subject_id equals the identity key hash of the verifying key and that both signature
halves verify.

**Sections 7 and 10, gaps.** `reconcile(local, remote)` compares a local identity-anchored copy with a
remote chain, after verifying both, and reports indices the remote lacks and the first index where the
two diverge. It reports; it never repairs.

## 2. Where the draft is silent or ambiguous, and the choice made

1. **HASH (Sections 4.1, 4.3, 11).** The draft never names the hash function; Section 11 leaves the
   suite to a future registry. Chosen: SHA3-256, the digest the NHE identity draft family uses for
   the identity key hash in `common.py`, so subject_id and entry hashes come from one function.
   HCTP uses SHA-256; a -01 should name one.
2. **Integer encoding inside CANON (Section 4.2).** "Each field is encoded as an 8-octet length
   prefix" and "integers are encoded as fixed 8-octet big-endian values" can be read as integers
   taking no prefix. Chosen: integers also carry the prefix (length 8). Without it the nullable
   token_count could not carry the absent sentinel unambiguously, since 2^64-1 is a valid integer.
   Integers are unsigned, 0 to 2^64-1; negatives are refused.
3. **Digest encoding inside CANON.** Chosen: raw octets (32), not hex text. Hex is used only in the
   local dict form (`to_dict`), consistent with `common.py`.
4. **subject_id (Sections 3, 4.1).** The draft says the subject is identified per the identity draft,
   whose stable identifier is the identity key hash. Chosen: subject_id is that hash as 64 lowercase
   hex characters, CANON-encoded as a UTF-8 string. Anything else is refused.
5. **content_hash under content_mode none (Sections 4.1, 5).** The field list does not mark
   content_hash nullable, but "none" means the content was not captured, so there is nothing to
   hash. Chosen: content_hash is required for `full` and `hash-only` and must be absent (the sentinel)
   for `none`. See item 1 in section 4 below.
6. **byte_count under content_mode none.** Always present per Section 4.1. Chosen: the caller must
   supply it when no content is passed; it is then an assertion the chain binds but cannot check.
   When content is passed, byte_count is its length and a mismatch is refused.
7. **token_count provenance (Section 4.1).** "Present only when a provider-reported count or a named
   tokenizer makes it reproducible" is not a keyword requirement. Chosen: enforce it as a refusal; a
   present token_count needs a non-null provider or a non-null tokenizer_id. An empty tokenizer_id is
   refused, since it names nothing.
8. **entry_index (Section 4.1).** "Monotonic position". Chosen: genesis is 0 (Section 4.3 implies it)
   and indices are consecutive; a gap is refused, since a gap is an omission.
9. **Timestamps.** RFC 3339 UTC with exactly nine fractional digits and a `Z`. Timestamps are not
   required to be non-decreasing across entries; the draft does not ask for it, and the order is
   carried by entry_index and the links.
10. **Domain separation.** The draft hashes CANON(subject_id) and CANON(entry) with the same HASH and
    no tag. They cannot collide: CANON(entry) begins with the length 8 and is far longer than 16
    octets, while a single field whose length is 8 is exactly 16 octets. No tag was added, since
    adding one would change the hashes the draft defines.
11. **Head signature message (Section 10).** The draft asks for signing the chain head but defines no
    message. Chosen: CANON of four fields, the tag `draft-ruvalcaba-nhe-audit-00/head`, subject_id,
    head entry_index and head entry hash.
12. **Proof object (Section 6).** The encoding is deferred (Section 9). Chosen locally: the target's
    predecessor through the head, metadata only, verified against a trusted or signed head. Without a
    trusted head the proof is refused, because internal consistency alone shows nothing about the
    real chain. The predecessor's own backward link leaves the proof and is taken as given; its hash is
    recomputed and must be the target's prev_hash.
13. **Scopes (Section 6).** Modeled as per-principal grants held by the chain object. Content scope
    does not imply proof scope either; each operation checks only its own scope.
14. **AEAD and nonces (Section 5).** AES-256-GCM, random 96-bit nonces, a per-key cap of at most 2^32
    seals, then refusal until rotation. Old keys are kept for reading. A vault is required for
    content_mode full: the draft says SHOULD encrypt; this implementation takes the stricter reading.
15. **Shared pieces missing from common.py.** `common.py` has microsecond timestamps and no AEAD. A
    nanosecond timestamp (`now_rfc3339_ns`, `check_timestamp`) and the AES-GCM vault are implemented
    locally in `audit.py`; `common.py` was not changed.

## 3. Deferred or not implemented

- **Wire, proof and envelope encodings (Section 9).** Deferred by the draft to -01. The dict and
  dataclass forms here are local only.
- **Complexity-divergence signal (Section 8).** A MAY, an analysis over the chain and out of scope for
  interoperation. Not implemented.
- **Provider-specific reasoning extraction (Section 7).** The draft leaves the procedure to each
  provider. The library accepts content already extracted.
- **Persistence.** The chain, grants, vault keys and per-key seal counters live in memory. A deployment
  must persist the seal counter with the key, or the nonce cap resets on restart; that is a host
  concern, not this library's.
- **External anchoring (Section 10).** Publishing heads to a transparency log is the alternative to
  signed heads; signed heads are implemented, external anchoring is not.
- **Registries (Section 11).** None requested by the draft.

## 4. Possible inconsistencies in the draft, as review input for -01

1. **content_hash nullability.** Section 4.1 lists content_hash as non-nullable, while Section 5 allows
   content to be "not captured at all". -01 should mark content_hash nullable for content_mode none,
   or define what is hashed in that case.
2. **Integer prefix.** Section 4.2 says every field is length-prefixed and that integers are fixed
   width; it should state whether integers carry the prefix. They must, for token_count to be nullable.
3. **HASH is undefined.** Sections 4.1 and 4.3 use HASH without naming it, so two conforming
   implementations need not interoperate.
4. **Proof access can confirm guessed content.** Section 6 says proof access reveals content_hash,
   and Section 10 says a verifier MUST NOT escalate from proof to content. For low-entropy content (a
   short command, a yes or no), an unsalted content_hash lets a proof holder confirm a guess. -01 may
   want a salted or keyed content_hash, with the salt held under the content scope.
5. **Neighbour linkage in a proof.** Section 6 asks for a proof that an entry "is correctly linked to
   its neighbors". In a plain hash chain that is only meaningful against a trusted head, which makes
   the proof O(n) in the distance to the head. The draft should say what the proof is anchored to.
6. **References.** Section 5 makes a MUST that rests on RFC 5116 and NIST SP 800-38D, and Section 4.3
   makes the genesis anchor normative on the identity draft, yet both RFC 5116 and the identity draft
   are listed as informative; NIST SP 800-38D and RFC 3339 are not listed. HCTP is cited at -00 while
   -01 is current.
7. **subject_id form.** Neither this draft nor the identity draft says how the identity key hash is
   rendered when it becomes the subject_id string (hex, base64, raw octets), and the choice changes
   every genesis anchor.
8. **byte_count under none.** "Always present" and "deterministic" cannot both hold when the content
   was never captured; the value is then the producer's unverifiable claim.
