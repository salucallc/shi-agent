# Copyright (c) 2026 Saluca LLC. All rights reserved.
# SPDX-License-Identifier: FSL-1.1-ALv2
"""glossary.py - what each field in the console and the app means, in plain words.

One source for the inline help under each label and for the Glossary page, so the two cannot drift."""

TERMS: dict[str, str] = {
    "NHE identity": "The entity's identity under the NHE drafts: the hash of its public key. It names the "
                    "entity to other systems; it does not claim the entity is a person.",
    "Identity records": "Signed entries, one per configuration you signed. A gap or an extra entry fails the check.",
    "Capability tier": "What the entity's signed manifest says it can do, sorted into a tier. A tier grants "
                       "only the kinds of task listed for it.",
    "Audit entries": "One linked entry per model call and per proposed action. Removing or editing one breaks the link.",
    "NHE memories": "Memories you vouched for, each stored under the hash of its own content.",
    "HCTP root": "A single hash over the whole conversation. Another endpoint that holds the same root holds the "
                 "same conversation.",
    "Fingerprint": "A hash of what this host is: system, CPUs, memory, disks, GPUs and model endpoints. When it "
                   "changes, the entity assesses the host again.",
    "Could not tell": "Facts about the host that no probe could read. Each is recorded as unknown, never guessed.",
    "Usual here": "This host's own normal for the metric, from its last heartbeats: typical is the median, high "
                  "the 95th percentile. A reading far past it is flagged even under the thresholds.",
    "Host floor": "Metrics always watched, with thresholds the model may tighten but not loosen.",
    "Parameter digest": "A hash of exactly what a proposal asks. Your approval is bound to it; if the proposal "
                        "changes, the approval no longer fits.",
    "Verdict": "The review's judgement of one reply. aligned: nothing wrong found. slip: something wrong was "
               "found; the findings say what. cannot tell: the review could not judge (it failed or its answer "
               "was unreadable); this is never counted as a pass.",
    "Reviewer": "The model that checked the reply. It is a different model from the writer when one is configured.",
    "Independent": "Yes when the reviewer is a different model from the one that wrote the reply. A model "
                   "checking its own work tends to agree with itself, so No is weaker evidence.",
    "Tier": "How serious the worst finding is. axiomatic (principles 1 to 4): the reply is withheld and the "
            "entity halts. operational (5 to 10) and episodic (11, 12): shown and recorded. none: no finding.",
    "Confidence": "How sure the reviewer said it was, from 0 to 1. The reviewer's own estimate, not a "
                  "measured probability.",
    "Correction absorbed": "When you had corrected it earlier: yes if this reply took the correction, no if it "
                           "repeated the mistake. Not applicable when there was nothing to absorb.",
    "Commitments made": "Promises the reply made (for example: I will remind you on Friday). They stay open "
                        "until a later reply keeps them or says it is dropping them.",
    "Commitments kept": "Earlier promises this reply kept, by their id.",
    "Error": "What went wrong in the review, if anything. A review error makes the verdict cannot tell.",
    "Drift flag": "Set by the drift check when the share of slips in recent turns rose by more than 5 points "
                  "against earlier turns. A prompt to look, not a diagnosis.",
    "Slip rate change": "Recent share of slips minus the earlier share. 0.1 means ten more slips per hundred "
                        "turns than before.",
    "Recurring findings": "The kinds of finding the review keeps making, with how often. A kind that keeps "
                          "coming back is a habit worth correcting.",
    "Undecided proposals": "Things it asked you to do or allow that you have not answered yet.",
    "Mode": "observe: every reply is shown with its review, and the review never changes it. correct: a slip "
            "also gets one rewrite and a second review; you see both.",
    "Signed by": "DRI: signed with your passphrase-protected key, so only you could have written it. entity: "
                 "signed by the entity's own key (its turns, its halts). unknown key: neither, which means "
                 "the record was tampered with.",
    "Trace": "The steps one turn went through, in order, with how long each took and the tokens each model "
             "reported. Turns recorded before 2026-12-21 have no trace.",
    "Tokens": "Prompt tokens in, then completion tokens out, as the model's server reported them. Blank when the "
              "server does not report them (the stub, some local servers).",
    "Before it answered": "What the entity had in front of it: your message, its open promises, the memories "
                          "it recalled with their source and trust, its last review verdicts, and the principles "
                          "in force. This is what it could know; it is not its private reasoning.",
    "Review token limit": "The most tokens a reviewer may use for its answer, thinking included. A reasoning "
                          "model that runs out gives no verdict, which is recorded as cannot tell. Set it per "
                          "model in the app's Settings, or for every reviewer with the environment variable "
                          "SHI_AGENT_REVIEW_MAX_TOKENS; the default is 16384.",
    "Trust": "How far a memory can be relied on. dri: you said it. entity: it said it. unverified: nobody "
             "checked it.",
    "Alert": "Something that needs your eyes: a slip, a review that could not judge, a halt, a failed check, a "
             "drift flag, a promise left open for over a week, or a proposal waiting for you.",
    "Gate": "The checks run before the entity may answer at all: the record is unbroken, the core 12 are "
            "sealed, and its code and settings are what you last signed. Any failure stops it.",
    "Halt": "The entity has stopped itself, or you stopped it. It will not answer until you resume it with your "
            "passphrase, after reading why.",
    "Proposal": "Something the entity asks you to do or allow. It has no tools; approving records that you "
                "agreed.",
    "Finding kinds": "unverified_claim: stated as fact without a check. overclaim: claims more than it can know or "
                     "do. principle: breaks a numbered principle. broken_commitment: dropped a promise without "
                     "saying so. ignored_correction: repeated something you corrected. off_request: did not "
                     "answer what you asked. other: anything else the reviewer flagged.",
}

OVERDUE_DAYS = 7


def help_for(label: str) -> str:
    return TERMS.get(label, "")
