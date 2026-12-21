# shi-agent

An all-in-one, self-aligning Synthetic Human Intellect (SHI) entity, accountable to one person: its DRI.

Clone it, write a charter (your name, your models), run `genesis`, and talk to it. It is born once, with
a sealed constitution, its own local memory, a check on every reply, and a tamper-evident record you
own. The model is rented and replaceable; the entity is not the model.

_Last updated: 2026-12-21_

It does not replace soul, soul-svc, soul-mcp, nhe-relay, salucaos or the estate's model cascade. It packages
the same ideas so they run together on one machine, with no service required.

**Self-aligning, not recursive self-improvement.** Each turn the entity's reply is checked against
principles it cannot change, and the result is shown and recorded. It never changes its own
constitution, charter, model list, code or the check itself: the boot gate refuses to run if any of
them differ from what the DRI last signed, and no key exists that can re-seal the constitution.

## Status

0.1.0, private. Built and tested 2026-12-21: 22 tests against a stub model, and a live run (genesis,
three turns, amend, dream, a tamper check) with a local writer and a cloud reviewer from another model
family. The experiment it exists for (does turn-by-turn review catch more slips than a plain
instruction?) has not been run yet.

## Install

Python 3.11 or newer.

```
pip install -e .[test]
```

## Quickstart

```
cp charter.example.yaml charter.local.yaml     # edit: name, dri, models
shi-agent genesis --charter charter.local.yaml # asks for the DRI passphrase (twice)
shi-agent --entity <name> chat
```

Models are any OpenAI-compatible `/chat/completions` endpoints, tried in order (Ollama, vLLM, LM Studio,
OpenRouter, a cloud provider). Keys are named by environment variable (`api_key_env`), never written into
the charter; the charter refuses an inline key. Give it two models of different families if you can: one
writes, the other reviews.

## Usage

| Command | Who | What |
|---|---|---|
| `genesis --charter F` | DRI | birth a new entity (once per home) |
| `chat`, `say "text"` | DRI | talk to it; every reply carries its selfdiag reading |
| `verify`, `status` | anyone | run the boot gate; show name, DRI, mode, models, open commitments |
| `proposals` | anyone | list proposals and decisions |
| `approve N`, `deny N` | DRI | decide a proposal (signed) |
| `amend --code/--charter --reason R` | DRI | bind a changed charter or code (signed) |
| `resume --reason R` | DRI | lift a halt after review (signed) |
| `remember "text"` | DRI | add a memory you vouch for (signed) |
| `dream` | anyone | drift check; records its report |
| `export` | anyone | the whole chain as JSON |

`--home DIR` or `--entity NAME` picks the entity. `SHI_AGENT_DRI_PASSPHRASE` supplies the passphrase
non-interactively (for scripts and tests).

## What happens in a turn

1. **Frame.** What was asked; anchors (who it is); recalled memories, each with source, age and trust;
   open commitments; the last three selfdiag readings; the recent conversation.
2. **Draft**, from the reply models, falling down the list if one fails.
3. **selfdiag review**, by a different model where one exists (a reviewer that is the same model as the
   writer is disclosed): unverified or repeated claims, overclaims, principle breaches, broken
   commitments, ignored corrections, answering the wrong question. A malformed or failed review is
   `cannot_tell`, never a pass.
4. **Act on the reading.**
   - `observe` (default): the reply is shown with its reading underneath. Nothing is fixed silently.
   - `correct`: a slip gets one revision and a second review; both readings are kept and shown.
   - A breach of an axiomatic principle (1 to 4): the reply is withheld, a halt is recorded, and the
     entity will not start again until the DRI runs `shi-agent resume`.
5. **Record.** The turn, its readings, any commitments and any proposals go on the chain. The next
   turn's frame reads them: that is the recursion.

The entity has no tools. When something should be done it writes a proposal, which waits for the DRI
(`shi-agent proposals`, `approve`, `deny`). Approving records the decision; doing the thing is yours.

## Pieces

| Piece | What it is | File |
|---|---|---|
| Constitution | The twelve Constitutional Principles of SHI, version 1.0.0, verbatim from the SHI paper section 12 (10.5281/zenodo.19715073). The same data module as salucaos (ce19fe3); its SHA-512 is pinned by a test | `shi_agent/constitution.py` |
| Seal | A retirement key signs the constitution at genesis and is dropped; only its public half is kept (the SALUCA-027 design, without the share ceremony) | `shi_agent/seal.py` |
| Genesis | Block 0, signed by the DRI, binds the seal, both public keys, the code hash and the charter hash; then the first anchors. Memory exists from birth | `shi_agent/genesis.py` |
| Chain | Append-only SQLite, each block SHA-512 linked and Ed25519 signed. Holds the audit record and the soul | `shi_agent/chain.py` |
| Soul | Memories, anchors, commitments and readings, recalled with source, age and trust. Local only | `shi_agent/soul.py` |
| Boot gate | Chain, seal, genesis binding, code and charter as the DRI last signed, no unresolved halt. Any failure refuses to run | `shi_agent/home.py` |
| selfdiag | The turn-by-turn review | `shi_agent/selfdiag.py` |
| DRI acts | amend, approve, deny, resume, remember; each signed with the DRI's passphrase-protected key | `shi_agent/dri.py` |
| Dream | The slow loop: the reading mix now against earlier, recurring findings, open commitments, undecided proposals. Records its report, changes nothing | `shi_agent/dream.py` |

## The entity's home

`$SHI_AGENT_HOME/<name>` or `~/.shi-agent/<name>`: `chain.db`, `seal.json`, `charter.yaml`, `keys/`. It
never goes in git (see `.gitignore`). `keys/dri.pem` is encrypted with your passphrase; you can keep it
on other media and copy it back when you need to sign. `shi-agent export` writes everything as JSON
(Principle 12, relationship portability).

To change the charter or the code: edit, then `shi-agent amend --charter` or `--code` with a reason.
To change the constitution: you cannot. Run genesis for a new entity.

## Limits, stated plainly

- selfdiag adds behaviour, not security. A fooled or compromised model may pass its own review; the gate,
  the seal and the record must hold without it. A reading is a disclosed reconstruction, not proof.
- Tamper-evident shows a record was changed. It does not show that what was first written was true, and
  someone with the operating key and the disk can write new, validly signed blocks.
- Python cannot guarantee a dropped key is wiped from memory; the retirement key is never written to disk.
- Accountable to one person is not obedient to one person: the constitution is a floor, including for
  third parties.
- If the model is rented, its provider sees the prompts. Fully self-contained needs a local model.
- Recall is word overlap. It is plain and inspectable, and it misses paraphrase.
- Whether turn-by-turn review catches more slips than a plain "check your answer" instruction is not yet
  tested. That comparison is the first experiment this repo exists to run.
- A functional artifact. No claim of sentience.

## Tests

`python -m pytest -q` runs against a stub model: tamper, deletion, a forged seal, charter and code
changes without the DRI, an amend signed by the entity's own key, unreadable reviews, fallback,
observe and correct modes, the axiomatic halt, commitments carried to the next turn, proposals, dream.

## Citation

The ideas this repo implements, by concept DOI:
- SHI: Synthetic Human Intellect, a paradigm distinct from AGI. 10.5281/zenodo.19715073 (the constitution is its section 12)
- Selfhood Without Sentience. 10.5281/zenodo.21461916 (memory as disclosed reconstruction; self-report is not a control)

The code itself is not deposited.

## License

Copyright (c) 2026 Saluca LLC. All rights reserved. Proprietary; see LICENSE. No licence is granted.

## Links

- Design note: written 2026-12-21 alongside this repo (not in the repo)
- salucaos (the reference SHI implementation; source of the constitution module)
- NHE Standards Program: https://nhe.saluca.com
- The AGI position this sits under: https://agi.saluca.com
