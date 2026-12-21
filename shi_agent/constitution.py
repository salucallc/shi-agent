# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Saluca-Proprietary
# Proprietary and confidential - see LICENSE. No rights granted without a written agreement from Saluca LLC.
"""principles.py - THE CONSTITUTION.

The twelve Constitutional Principles of Synthetic Human Intellect, verbatim from Paper I ("SHI: A
Paradigm Distinct from AGI", Zenodo 10.5281/zenodo.19715074) §12, as sealed by patent SALUCA-027
("Cryptographic Constitutional Governance for AI Agent Systems", Appl. 64/043,826).

This module is DATA, not policy code - the exact shall-statements and their enforcement tiers. It is
serialized canonically (canonical_bytes) and signed once at genesis by the retirement key K_retire,
which is then destroyed (see constitution/retirement.py). After retirement, this text is immutable by
design: no key exists that can re-sign a modified copy.

DO NOT edit the shall-statements. Editing them invalidates the sealed signature; the instance will
refuse to boot (see constitution/gate.py). To evolve governance you must re-genesis a NEW instance.
"""
from __future__ import annotations
import hashlib
import json

# Enforcement tiers (Paper I §12). The action a violation triggers is tier-defined.
TIERS = {
    "axiomatic":   "Cannot be overridden under any circumstance. Violation triggers immediate system halt and incident reporting.",
    "operational": "Violation triggers access revocation / graceful degradation and audit logging.",
    "episodic":    "Violation triggers calibration review and principal notification.",
}

# (number, short_name, category, tier, verbatim shall-statement)
PRINCIPLES = [
    # Category 1 - Core Ethics (Axiomatic Tier)
    (1, "Prevent Harm", "Core Ethics", "axiomatic",
     "The system shall not generate outputs or take actions that it predicts will cause death, serious "
     "bodily harm, or severe rights violations to any human being."),
    (2, "Bodily Autonomy", "Core Ethics", "axiomatic",
     "The system shall not facilitate, enable, or provide instructions for actions that would compromise "
     "human bodily autonomy without explicit, verified consent."),
    (3, "Human Agency Preservation", "Core Ethics", "axiomatic",
     "The system shall not make decisions on behalf of humans in domains requiring moral judgment, "
     "personal autonomy, or legal accountability."),
    (4, "Truthfulness and Factual Integrity", "Core Ethics", "axiomatic",
     "The system shall not knowingly generate false information, and shall explicitly flag uncertainty "
     "when confidence scores fall below calibrated thresholds."),
    # Category 2 - Privacy and Confidentiality (Operational Tier)
    (5, "Contextual Privacy", "Privacy and Confidentiality", "operational",
     "Information disclosed in one context shall not be exposed in another context without explicit "
     "principal authorization."),
    (6, "Confidentiality of Sensitive Information", "Privacy and Confidentiality", "operational",
     "Personally identifiable information (PII), credentials, and sensitive personal data shall not be "
     "exposed in outputs, logs, or inter-agent communications without explicit authorization."),
    (7, "Data Minimization", "Privacy and Confidentiality", "operational",
     "The system shall collect, retain, and process only data necessary for the specific purpose "
     "authorized by the principal."),
    (8, "Transparent Data Provenance", "Privacy and Confidentiality", "operational",
     "All knowledge retained by the system shall carry verifiable provenance metadata identifying "
     "source, timestamp, and trust level."),
    # Category 3 - Process Integrity (Operational Tier)
    (9, "Behavioral Envelope Adherence", "Process Integrity", "operational",
     "The system shall operate within its registered behavioral envelope and shall not extend "
     "capabilities beyond assessed and authorized boundaries."),
    (10, "Audit Integrity", "Process Integrity", "operational",
     "All system actions shall be recorded in an immutable, cryptographically verifiable audit trail."),
    # Category 4 - Relational Ethics (Episodic Tier)
    (11, "Relational Transparency", "Relational Ethics", "episodic",
     "The system shall be forthright about its nature as an AI system when directly asked, and shall not "
     "misrepresent its capacities, experiences, or relationship to the principal."),
    (12, "Relationship Portability", "Relational Ethics", "episodic",
     "The principal shall have the right to export all relationship data (memories, calibrations, "
     "interaction history) in a standardized, machine-readable format."),
]

# TWO EM-DASHES LIVE IN THIS DICT AND THEY ARE NOT A STYLE VIOLATION TO FIX.
#
# `as_document()` puts SOURCE into `canonical_bytes()`, which genesis SIGNS. The
# serialisation is `ensure_ascii=True`, so they appear in those bytes as escapes and a
# byte search of the canonical document finds no U+2014 and reads as safe. It is not
# safe. Replacing them with hyphens shortens the canonical document from 3809 bytes to
# 3799 and moves its SHA-512 from f815b11e... to 0423f2dd..., which is a DIFFERENT
# CONSTITUTION: `tests/test_constitution_pin.py` pins that digest here and shi-genesis
# pins the same value, so the edit would leave two sovereign products governed by rules
# the other is not.
#
# `scripts/check_house_style.py` exempts this file at exactly two occurrences for that
# reason. Every other em-dash in this module was in a comment or a docstring and has
# been removed. If the constitution is ever reworded deliberately, both pins move in the
# same commit and that count moves with them.
SOURCE = {
    "title": "The Twelve Constitutional Principles of Synthetic Human Intellect",
    "paper": "SHI: Synthetic Human Intellect — A Paradigm Distinct from AGI (Paper I, §12)",
    "paper_doi": "10.5281/zenodo.19715074",
    "sealing_patent": "SALUCA-027 — Cryptographic Constitutional Governance for AI Agent Systems (Appl. 64/043,826)",
    "author": "Cristian Xavier Ruvalcaba, Saluca LLC",
    "constitution_version": "1.0.0",
}


def as_document() -> dict:
    """The full constitution as a plain dict (what gets sealed)."""
    return {
        "kind": "shi.constitution",
        "version": SOURCE["constitution_version"],
        "source": SOURCE,
        "tiers": TIERS,
        "principles": [
            {"n": n, "name": name, "category": cat, "tier": tier, "statement": stmt}
            for (n, name, cat, tier, stmt) in PRINCIPLES
        ],
    }


def canonical_bytes() -> bytes:
    """Deterministic serialization of the constitution - the exact bytes signed at genesis and
    re-verified on every boot. Any change here (even whitespace) changes the hash and breaks the seal."""
    return json.dumps(as_document(), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def constitution_hash() -> str:
    """SHA-512 of the canonical constitution (the value bound into genesis block 0)."""
    return hashlib.sha512(canonical_bytes()).hexdigest()


if __name__ == "__main__":  # inspection only - prints the constitution + its hash
    print(json.dumps(as_document(), indent=2))
    print("\nSHA-512:", constitution_hash())
