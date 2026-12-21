# draft-ruvalcaba-nhe-arch-00: how shi-agent conforms

The architecture document defines no wire format (section 1). It defines what an NHE is (section 2),
three invariants every companion document must preserve, seven components (section 4) and a trust model
(section 5). This note maps each to shi-agent.

## Section 2: a functional artifact

shi-agent makes no claim that the entity is alive, sentient, conscious or a person. Its constitution's
principles are operational rules, and the README and console describe mechanisms only. The memory
reconstruction principle (Selfhood Without Sentience) is the same framing.

## The three invariants

| Invariant | What arch-00 requires | How shi-agent meets it |
|---|---|---|
| Operator control | suspendable and terminable by the operator at any time; continuity never prevents it | The operator is the DRI. Halt: the console or app leaves a request and the entity signs a halt block before its next turn; only the DRI's passphrase resumes it. Termination: the DRI signs a revocation record on the entity's NHE identity chain (identity-00 section 9); a revoked identity fails the boot gate permanently. HCTP transfer carries the chain, so a revocation travels with it. |
| Inspectability | state, reasoning record and actions exposable in verifiable form to an authorized party | The console reads everything, read-only. Every turn is an NHE audit entry (audit-00) whose integrity a verifier checks without trusting the entity; the content-blind export proves order and signatures without the conversation. Nothing depends on being unobservable. |
| Bounded authority | acts only within an explicit, revocable grant conferred from outside | The entity has no tools. It proposes; the DRI decides. Its constraint manifest (bootstrap-00) is derived from the DRI-signed charter, every proposal passes dispatch gating, and any approved action carries an intent-scoped, single-use credential (authz-00) whose parameter digest the DRI saw. |

## The seven components (section 4)

| Component | Companion document | Module |
|---|---|---|
| Identity | draft-ruvalcaba-nhe-identity-00 | `shi_agent/nhe/identity.py` |
| Continuity | draft-ruvalcaba-hctp-01 | `shi_agent/nhe/hctp.py` |
| Memory | draft-ruvalcaba-nhe-memory-00 | `shi_agent/nhe/memory.py` |
| Mesh | draft-ruvalcaba-nhe-mesh-00 | `shi_agent/nhe/mesh.py` |
| Reasoning and Audit | draft-ruvalcaba-nhe-audit-00 | `shi_agent/nhe/audit.py` |
| Governance and Authority | draft-ruvalcaba-nhe-bootstrap-00, draft-ruvalcaba-nhe-authz-00 | `shi_agent/nhe/bootstrap.py`, `shi_agent/nhe/authz.py` |
| Observability and Control | (existing operational standards; section 4.7) | the read-only console and the halt path |

Section 4.7's optional content-blind behavioral attestation is not implemented. arch-00 lists it as a
lower-priority candidate with no companion document.

## Section 5: trust model

- The operator is the root of control: the DRI's key signs genesis, every change to code or charter,
  resumption and revocation. The entity's own key signs only its turns and its halts.
- A relying party verifies, never trusts: identity through the identity chain and proof of control,
  state through HCTP roots, reasoning through the audit chain.
- Peers are mutually distrusting: mesh messages are signed with the identity suite and are accepted
  only from an identity whose chain verifies and is not revoked.
- Confidentiality comes from the transport or explicit encryption (audit-00 AEAD content), not obscurity.
