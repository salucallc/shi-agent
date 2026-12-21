# NHE Memory in shi-agent

Implements draft-ruvalcaba-nhe-memory-00 (specs/draft-ruvalcaba-nhe-memory-00.txt) as a pure library,
`shi_agent/nhe/memory.py`, tested by `tests/test_nhe_memory.py`. It uses the shared canonical JSON,
SHA3-256 and the `ed25519+ml-dsa-65` suite from `shi_agent/nhe/common.py`, and nothing else beyond the
standard library.

## 1. What is implemented, section by section

**Section 4.1, record structure.** `MemoryRecord` carries `record_id`, `content_type`, `content`,
`content_hash`, `relational_pairs` and `back_references`. `build_record` makes a record from the referenced
records themselves: each `RelationalPair` freezes the referenced record's `record_id` and its `content_hash`
as they are at write time. `back_references` are held by the store in a separate append-only map per record
and are never an input to any digest. `record_id` is content-addressed: SHA3-256 over a domain tag and the
canonical JSON of the forward fields (`content_type`, `content_hash`, `relational_pairs`). That makes it
write-once and version-specific by construction: a record whose forward fields change is a different record.

**Section 4.2, CANON.** `canon(content_type, content)`: text is NFC-normalized UTF-8, structured is RFC 8785
canonical JSON (sorted members, no insignificant whitespace, UTF-8) through `common.jcs`, binary is the
octets verbatim. `content_hash` is SHA3-256 of that, as lowercase hex. The same function is used at write
time and at validation time; there is no second code path.

**Section 4.3, version-specific references.** `RecordStore` has exactly one lookup, `get(record_id)`. There
is no "latest on subject X" query in the module, so validation cannot re-run a selection. `write` accepts
referenced record_ids only (64 lowercase hex characters) and refuses anything else, including a topic
string. Tests write a newer record on the same subject and show the older reference still validates and
still resolves to the frozen record_id, and that relational validation reads only the direct references.

**Section 4.4, validation and tamper localization.**
- `validate_content(record)`: recompute HASH(CANON(content)) and compare. The record alone.
- `validate_relational(record, resolve)`: for each pair, fetch by record_id, recompute the referenced
  content hash, compare. Returns a `PairFinding` per pair (`ok`, `missing`, `mismatch`).
- `validate_identity(record)`: recompute `record_id` from the forward fields. This is an addition; see
  section 2 below for why.
- `localize(store, record_id)` returns a verdict: `tampered` (own content check fails, this is the
  tampered node), `identity_mismatch` (content matches its hash but the forward fields do not match the
  record_id: an altered pointer, or a content and hash rewritten together), `observing_upstream` (this
  record is intact, and the fault is localized to the listed referenced record_ids), `intact`, or
  `missing`.
- `corroborate(store, referenced_id)` uses the referenced record's back_references as an index of later
  records that cite it, then reads each witness's claim from the witness's own write-once pair, counting
  only witnesses that pass their own content and identity checks. Verdicts: `consistent`,
  `referenced_altered`, `witnesses_disagree`, `no_witnesses`.

**Section 4.5, atomicity.** `RecordStore.commit` validates a complete record and enters it with one map
assignment, so no committed state holds a payload without its hash and pairs. A record with back_references
already set is refused at commit. `patch_back_reference(referencing, referenced)` is idempotent and keyed on
that pair; `repair_back_references` re-runs every follow-on and is safe to repeat. A test commits a record,
skips the patch (the crash), shows the graph fully valid, then repairs twice (1 patch, then 0).

**Section 7, Part I.** Forged or stale back_references never change a verdict (tested). `attest(record_id,
key)` and `verify_attestation(record, attestation, public)` bind a record to its author's NHE identity with
a hybrid signature over the record_id, which already covers content_hash and relational_pairs.

**Section 5.1, delta.** `compute_delta(base, derived)` returns a `Delta` of `new`, `modified` (each naming
the `prior_content_hash` it changed from) and `absent` (each naming the version that went missing). Absence
is only a confidence reduction signal: on merge it appends an `absent` event to that version and never
removes anything. Tests apply forty absence signals and the version is still there, at a confidence of at
least one part per million, and is non-authoritative.

**Section 5.2, reputation-weighted merge.** `bounded_confidence(base, reputation, depth_factor)` is
effective = base_confidence x contributor_reputation x the optional depth factor, rounded toward zero so it
never exceeds either bound. Every contribution enters at that value, never at its self-asserted one.
Equivalent proposals are clustered into one version whose confidence is corroborated. The reputation
function is a pluggable policy (`MergePolicy.reputation`, any object with `initial()` and `update(current,
outcome)`). `EmaReputation` is the **default, and it is one choice among many, not part of the protocol**:
an exponential moving average starting at 0.5, moving toward 1 on `accepted` (alpha 0.05) and
`human_confirmed` (alpha 0.2), toward 0 on `contradicted` (alpha 0.2), clamped to stay in (0, 1]. Unknown
outcomes are refused, and a policy that returns a value outside (0, 1] is refused.

**Section 5.3, provenance and lineage.** A contributor is named by its `identity_key_hash` (SHA3-256 of the
hybrid public key's wire form, per identity-00 section 3). A proposal is the delta plus the contributor id,
signed with the contributor's hybrid key (`sign_delta`), and the store keeps every accepted proposal. Each
item version holds events (`contribute` or `absent`) that point to the proposal digest. A derived contributor
is registered with a lineage edge to its origin, proven by the parent's signature over the child's identity
(`derivation_certificate`, `register_derived`). `trace` returns every attribution with the full chain of
contributors behind it, and `verify_provenance` re-verifies every proposal signature, every lineage
certificate, and that every event really came from the proposal it names.

**Section 5.4, lineage quarantine and the independence guard.** `quarantine(contributor)` marks the
contributor and its derived lineage. Every version with a contribution from that lineage reports status
`quarantined` and confidence equal to the quarantine value; nothing is deleted and the rest of the store is
untouched. Confidence is computed by replaying a version's events, so the lineage's absence signals on other
items are rolled back too (the abstract's lineage-scoped rollback). A quarantined contributor's later
proposals and derivations are refused. `independent(a, b)` implements the guard; a contribution counts toward
corroboration only if its contributor is independent of every contributor already counted on that version,
and a repeated contribution by the same contributor never counts twice.

**Section 7, Part II.** Both MUST mechanisms (bounded merge and the independence guard) are always on; there
is no switch to disable either. `is_authoritative` returns False for quarantined and near-zero versions.

## 2. Where the draft is silent or ambiguous, and the choice made

- **Hash function (4.1).** Not named. SHA3-256, the chain-linkage hash of identity-00 section 8, so the
  suite uses one digest throughout.
- **record_id (4.1).** Only described as "write-once, version-specific". Chosen: a content address over
  the forward fields with the domain tag `nhe-memory-00/record-id`. Consequence: two records with the same
  content type, content and references are the same record, and committing it again is a no-op.
- **Forward-field integrity (4.1, 4.4).** The draft calls relational_pairs write-once but no digest covers
  them, so a tampered pair looks exactly like an upstream tamper under the two checks of 4.4. Binding the
  pairs and the content type into record_id lets `validate_identity` localize an altered pointer to the
  record that holds it. It is an additional check; the two checks of 4.4 are implemented exactly as written.
- **Content type (4.1, 4.2).** CANON depends on the type but 4.1 lists no type field. Chosen: a
  `content_type` field (`text`, `structured`, `binary`, the three names in section 8), bound into record_id.
  content_hash itself stays HASH(CANON(content)) with no type prefix, as written.
- **Structured content (4.2).** "Lexicographically sorted" does not say by what unit, and numbers are not
  addressed. Chosen: RFC 8785 as restricted in common.py (UTF-16 code unit order, floats refused). Strings
  inside structured content are not NFC-normalized, since RFC 8785 does not do so. Only an object or an
  array is accepted as structured content.
- **Encodings.** Hashes, record_ids and binary content are lowercase hex in the JSON forms, as in the rest
  of the suite. The JSON forms here are in-memory models, not the wire format section 6 defers.
- **Referencing a damaged record (4.3).** Not addressed. `write` refuses to reference a record that fails
  its own content or identity check, because hashing it into a new pair would launder the damage.
- **Loading untrusted records.** `import_raw` loads without judging integrity so a damaged store can be
  localized; shape errors (missing or unknown fields, bad hex) are still refusals.
- **Attestation (7).** Section 7 requires an identity signature where authorship must be proven but does
  not say over what. Chosen: over the record_id, with the domain tag `nhe-memory-00/record-attestation`.
- **Number representation (5.2).** Confidence and reputation are reals in the draft, but the shared
  canonical JSON refuses floats. Chosen: integers in parts per million (`SCALE` = 1,000,000), every product
  rounded toward zero so a bound is never exceeded.
- **Identifying the derived-from slice (5.1).** Not addressed. `SharedMemory.checkout` issues a slice and
  remembers its digest (SHA3-256 over the sorted item_id and content_hash pairs, tag `nhe-memory-00/slice`).
  A delta names that digest as `base`; a merge refuses an unknown base and refuses a modified or absent entry
  whose prior hash does not match the slice ("cannot tell what it changed" is a refusal).
- **What counts as modified (5.1).** A change of content. A change of confidence alone with the same content
  is not a delta entry, so a contributor cannot raise an item by re-asserting it. An empty delta is refused.
- **Modification semantics (5.1, 5.2).** A modification adds a new version of the item; the prior version is
  kept, so nothing is lost. The current version is the active one with the highest confidence, earliest
  merged on a tie.
- **Proposal signing and contributor binding (5.3, 7).** The draft requires identity binding but no
  mechanism. Chosen: the contributor signs the canonical JSON of {contributor, delta} with the domain tag
  `nhe-memory-00/delta`; lineage edges are proven by a parent signature with the tag `nhe-memory-00/derive`.
- **Corroboration formula (5.2).** Not given. Chosen: noisy-OR over counted contributions, 1 - (1 - c)(1 - e),
  counted in merge order. Clustering by default is exact content_hash equality, through a pluggable
  `MergePolicy.equivalent` hook for embedding similarity. A new item clusters across items; a modification
  clusters only within its own item; quarantined versions are not cluster targets.
- **Absence reduction (5.1).** Not quantified. Chosen: confidence x (1 - reputation x w) with w = 1/2,
  never below one part per million, so a fully reputable contributor's absence signal halves confidence.
- **Depth factor (5.2).** "Optionally". The default is no discount; `MergePolicy.depth_factor` takes a
  function of lineage depth (tested with 1/(depth + 1)).
- **Lineage distance (5.4).** "A configured lineage distance". Default 3; values below 1 are refused.
- **Siblings (5.4).** The literal rule makes two children of one parent independent. The default policy
  also treats contributors sharing an ancestor within the distance as non-independent
  (`common_ancestor_is_dependent`), which is stricter than the MUST NOT and never weaker. The literal rule is
  available by turning that off, and a test shows it admits sibling corroboration.
- **Quarantine value and "near-zero" (5.4, 7).** Not given. Quarantine value 0, and below 0.01 is near-zero
  for `is_authoritative`.
- **Quarantine scope (5.4).** Implemented as written: every item attributed to the lineage is quarantined,
  including one an outside contributor also corroborated. See section 4 below.

## 3. Deferred or not implemented

- **Wire format and transport (section 6).** Deferred by the draft to -01; the JSON forms here are models.
  HCTP transport of a delta is not wired.
- **IANA registries (section 8).** None requested by -00.
- **Durable storage.** The stores are in memory. Atomicity is modelled by a single assignment of a complete
  validated object; a durable or sharded backend would have to keep the same commit and follow-on contract.
- **Embedding-similarity clustering.** Only the hook exists; no model is called (no network, no new
  dependencies).
- **Releasing a quarantine.** The draft describes quarantine only; there is no release operation.
- **Identity chain checks.** Contributors are bound to an identity_key_hash and a hybrid key. Verifying the
  contributor's identity chain, profile or revocation status (identity-00) is left to the identity module.
- **Confidentiality (section 7).** Encryption of sensitive content belongs to the transport or an encryption
  layer, not to this module.
- **Reputation outcomes.** The store does not infer acceptance or contradiction by itself; the caller
  reports outcomes with `record_outcome`.
- Nothing in common.py was missing; the domain tags and fixed-point helpers are local to this module.

## 4. Possible internal inconsistencies, as review input for -01

1. **relational_pairs are write-once but unprotected.** 4.1 covers only content with content_hash, and 4.4
   validates only content and pairs against referenced records. A tampered pair in an intact record is then
   reported as that record "observing an upstream tamper" at a record that is in fact fine. Back-references
   help only if other witnesses exist. Binding the forward fields into record_id, or into a signature, would
   close this.
2. **The independence guard admits siblings.** 5.4 states its purpose as stopping a compromised contributor
   from "deriving sub-contributors that confirm its own items", but by the definition given two children of
   the same parent are independent of each other, so they can confirm each other's items. A common-ancestor
   clause would close this.
3. **Quarantine can be weaponized.** "All items attributed to that contributor" includes items independent
   contributors also corroborated. A contributor expecting to be discredited could corroborate good items so
   that its later quarantine takes them down. -01 could quarantine only versions attributed solely to the
   lineage and recompute the rest without the lineage's contributions.
4. **"Lineage-scoped rollback" (Abstract) is not described in the body.** 5.4 only sets confidence to a
   quarantine value. Whether a quarantined lineage's absence signals on other items are undone is not said.
   This implementation undoes them.
5. **CANON needs a type the record does not carry.** 4.2 canonicalizes by type but 4.1 has no type field,
   and text and binary with the same octets hash the same.
6. **"Lexicographically sorted member names"** does not match RFC 8785, which sorts by UTF-16 code units; the
   two differ for characters outside the Basic Multilingual Plane. Numbers are not addressed at all.
7. **Identity binding is required but has no mechanism.** Sections 2, 5.3 and 7 rely on provenance being
   "identity-bound", and 7 calls lineage quarantine dependent on it, but no signed object is defined.
8. **The delta names no base.** 5.1 defines a delta against "the slice it was derived from" without a way to
   identify that slice, so a merge cannot tell a stale or false modification from a real one.
9. **Reputation range versus floors.** Reputation is in (0, 1], but the draft gives no rule that keeps an
   EMA from reaching 0, and "near-zero" (section 7) and the quarantine value (5.4) are undefined.
10. **Naming against the architecture.** arch-00 section 4.3 calls this surface a "verifiable memory-chain
    format, a hash-linked structure"; memory-00's abstract says the design deliberately avoids a linear
    chain. The reference to HCTP cites -00 while -01 is current.
