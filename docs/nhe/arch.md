# draft-ruvalcaba-nhe-arch-00: how shi-agent conforms

The architecture document defines no wire format (section 1). It defines what an NHE is (section 2),
three invariants every companion document must preserve, seven components (section 4) and a trust model
(section 5). This note maps each to shi-agent as built, and says plainly where something is a library
only and not yet part of a running entity.

## Section 2: a functional artifact

shi-agent makes no claim that the entity is alive, sentient, conscious or a person. Its constitution's
principles are operational rules, and the README and console describe mechanisms only. The NHE identity
is a key commitment plus a lineage of signed configurations, nothing more.

## The three invariants

| Invariant | What arch-00 requires | How shi-agent meets it |
|---|---|---|
| Operator control | suspendable and terminable by the operator at any time; continuity never prevents it | The operator is the DRI. **Suspend:** the console or app leaves a halt request; the entity signs a halt block before its next turn, and only the DRI's passphrase resumes it. **Terminate:** `shi-agent nhe revoke` signs a revocation record onto the entity's identity chain with the DRI's operator key (identity-00 section 9). From then on the boot gate refuses the entity, and `resume` does not lift it. |
| Inspectability | state, reasoning record and actions exposable in verifiable form to an authorized party | The console reads everything, read-only. Every model call and every proposed action is an audit-00 entry, hash-linked from the identity, carrying the digest and size of the text (hash-only content mode); the text itself stays in the entity's own signed chain. The boot gate re-verifies the identity chain, the manifest, the audit chain and the memory records on every start. |
| Bounded authority | acts only within an explicit, revocable grant conferred from outside | The entity has no tools: it can only reply and propose. Its signed capability manifest (bootstrap-00) lists exactly those two action classes and is classified into the `conversational` tier. Every proposal is supervised (authz-00); when the DRI approves, the approval becomes a single-use credential bound to the parameter digest the DRI was shown, and an approval whose digest no longer matches the proposal is refused. Nothing in shi-agent executes a credential yet: it records that the grant exists and can be checked. |

## The seven components (section 4)

| Component | Companion document | Module | In a running entity |
|---|---|---|---|
| Identity | draft-ruvalcaba-nhe-identity-00 | `shi_agent/nhe/identity.py` | Yes: created at genesis, a record per signed amendment, revocation is termination. Proof of control is in the library, not yet exposed. |
| Continuity | draft-ruvalcaba-hctp-01 | `shi_agent/nhe/hctp.py` | Yes: the conversation is an HCTP chain (`shi-agent nhe hctp`, the console's HCTP root), and `speak.hctp_transfer` sends it over a full HCTP session. No network transport is bundled. |
| Memory | draft-ruvalcaba-nhe-memory-00 | `shi_agent/nhe/memory.py` | Part I yes: memories the DRI vouches for are content-addressed records. Part II (shared reconciliation) is a library only. |
| Mesh | draft-ruvalcaba-nhe-mesh-00 | `shi_agent/nhe/mesh.py` | Library only. shi-agent does not join a mesh; that is shi-mesh's job. |
| Reasoning and Audit | draft-ruvalcaba-nhe-audit-00 | `shi_agent/nhe/audit.py` | Yes: one entry per model call and per proposal. |
| Governance and Authority | draft-ruvalcaba-nhe-bootstrap-00, draft-ruvalcaba-nhe-authz-00 | `shi_agent/nhe/bootstrap.py`, `shi_agent/nhe/authz.py` | Yes: signed manifest and tier; supervised approvals with credentials. The registration handshake with a coordinator is a library only. |
| Observability and Control | (existing operational standards; section 4.7) | the read-only console, its Standards page, and the halt path | Yes |

Section 4.7's optional content-blind behavioral attestation is not implemented. arch-00 lists it as a
lower-priority candidate with no companion document.

## Section 5: trust model

- The operator is the root of control. The DRI's key signs genesis, every change to code or charter,
  resumption, enrolment and revocation. The DRI's NHE operator key, sealed under the same passphrase,
  signs only revocations. The entity's own keys sign its turns, halts, audit entries and manifest.
- The anchor is the entity's signed chain: the DRI-signed `nhe` block names the identity and operator
  public keys, so a swapped key file or identity chain fails the boot gate. Any `nhe` block not signed
  by the DRI is refused.
- A relying party verifies, never trusts: the identity chain against the anchored key, the audit chain
  from the identity anchor, HCTP roots block by block. Packaging these into an export a third party can
  check without the entity's home is not built yet.
- Peers are mutually distrusting (mesh-00): the library signs envelopes and checks them against known
  peer keys. A running entity has no peers until shi-mesh.
- Confidentiality comes from the transport or explicit encryption, not obscurity. The audit file holds
  digests only.

## Where things live in an entity home

`<home>/nhe/`: `identity.seeds` (the entity's NHE key), `operator.sealed` (the DRI's operator key,
scrypt plus AES-256-GCM under the DRI passphrase), `identity.json`, `manifest.json`, `audit.jsonl`,
`memory.json`, `authz.key` and `authz.db` (action tokens, single use). The binding is
`shi_agent/speak.py`.

An entity born before this version is refused by the boot gate until its DRI enrols it, from the app or
with `shi-agent nhe enroll`. Its code hash also changed with this version, so it needs
`shi-agent amend --code` first, as after any update.
