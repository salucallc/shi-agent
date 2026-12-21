# shi-agent and the NHE protocol suite

shi-agent speaks the NHE suite and HCTP from the draft texts in `specs/` (fetched from
https://www.ietf.org/archive/id/ on 2026-12-21; NHE documents at -00, HCTP at -01).

The -00 NHE drafts fix data models and procedures and defer wire encodings to -01. Where a draft is
silent, this implementation makes one choice and records it, with the section it fills, in the
per-document notes here. Those notes are written to be useful as review input for each -01.

Shared choices (`shi_agent/nhe/common.py`):
- Canonical form is RFC 8785 (JCS), restricted to objects, arrays, strings, integers, booleans and null;
  floats are refused.
- Binary fields are lowercase hexadecimal.
- The signature suite is `ed25519+ml-dsa-65`: both halves must verify. The public key's wire form is the
  suite name, a zero octet, the 32-octet Ed25519 key, then the 1952-octet ML-DSA-65 key;
  `identity_key_hash` is SHA3-256 over that wire form.
- Timestamps are RFC 3339 UTC with microseconds, `YYYY-MM-DDTHH:MM:SS.ffffffZ`.

## How a running entity uses these modules

`shi_agent/speak.py` binds an entity home to the modules here; [arch.md](arch.md) says what each draft
does in a running entity and what stays a library. Per-draft notes, each with the choices made where
the draft is silent, what is deferred and review input for the next revision:
[identity](identity.md), [audit](audit.md), [memory](memory.md), [bootstrap](bootstrap.md),
[authz](authz.md), [mesh](mesh.md), [hctp](hctp.md).

Choices made in the binding:
- The identity profile committed by each record is the entity, its DRI, and the constitution, code and
  charter hashes the DRI last signed. A record is appended on every amendment.
- The DRI's NHE operator key is sealed under the DRI passphrase (scrypt, then AES-256-GCM) and signs only
  revocations.
- Audit entries use the hash-only content mode: the text lives in the entity's own signed chain, so the
  audit file holds no conversation. Provider-reported token counts are recorded with the provider named.
- Every proposal is the action (`dri`, `proposal`), assessed moderate and supervised. The mode table maps
  every sensitivity to supervised; config can only narrow that.
- The approval's credential is signed by the entity's operating key (Ed25519; JOSE has no algorithm for
  the hybrid suite), and the DRI's answer by the DRI key.
- HCTP blocks are the conversation in order, a user block then an assistant block per turn. The summary
  is a truncation to 120 code points, since -01 leaves deterministic summarization open.
- An entity born before NHE support is enrolled by its DRI; its audit chain begins at enrolment.
