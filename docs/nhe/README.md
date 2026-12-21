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
