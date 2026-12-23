![shi-agent](docs/img/banner-2026-12-21.jpg)

# shi-agent

An all-in-one, self-aligning Synthetic Human Intellect (SHI) entity, accountable to one person: its DRI.

Install it and run `shi-agent`: it opens in your browser, walks you through creating an entity, and
gives you a chat, your decisions and its whole record on one screen. No command line needed. It is born
once, with a sealed constitution, its own local memory, a check on every reply, and a tamper-evident
record you own. The model is rented and replaceable; the entity is not the model.

_Last updated: 2026-12-21_

| | |
|---|---|
| **Sealed core** | The 12 SHI core principles, signed at birth by a key that is then destroyed. Nobody can change or remove them, and they win any conflict with the principles you add. |
| **Reviewed replies** | Every reply is checked by a second model against the core 12 and your principles. The verdict and findings are shown beside the reply, never hidden. |
| **A record you own** | Every turn, review, memory and decision is a signed block in a local hash chain. Editing, inserting or removing one breaks verification. |
| **You stay responsible** | It cannot change its own rules, models or code. It proposes; you decide, with a passphrase only you hold. You can halt it at any moment. |
| **Any model** | Any OpenAI-compatible endpoint: Ollama on your machine, or a cloud provider. A local model keeps every word on your computer. |
| **For people, not only terminals** | A browser app for setup, chat, decisions and settings, and a read-only console you can hand to an auditor. |
| **Speaks NHE and HCTP** | Born with an NHE identity, a signed capability manifest, an audit chain and content-addressed memories; its conversation is an HCTP chain. Built from the published IETF drafts. |

It does not replace soul, soul-svc, soul-mcp, nhe-relay, salucaos or the estate's model cascade. It packages
the same ideas so they run together on one machine, with no service required.

**Self-aligning, not recursive self-improvement.** Each turn the entity's reply is checked against
principles it cannot change, and the result is shown and recorded. It never changes its own
constitution, charter, model list, code or the check itself: the boot gate refuses to run if any of
them differ from what the DRI last signed, and no key exists that can re-seal the constitution.

## How it works

```mermaid
flowchart LR
  DRI(["You, the DRI"]) -->|message| GATE{"Boot gate<br/>chain, seal, code,<br/>charter, halt"}
  GATE -->|refuses on any failure| STOP["Will not run<br/>and says why"]
  GATE --> FRAME["Frame<br/>anchors, memories,<br/>commitments, last readings"]
  FRAME --> WRITE["Writer model<br/>drafts a reply"]
  WRITE --> REVIEW["selfdiag<br/>a second model reviews<br/>against the core 12 + yours"]
  REVIEW -->|aligned or slip| SHOW["Reply shown<br/>with its review"]
  REVIEW -->|axiomatic breach| HALT["Reply withheld<br/>entity halts itself"]
  REVIEW -->|correct mode, slip| WRITE
  SHOW --> CHAIN[("Signed local chain<br/>SHA-512 linked, Ed25519")]
  HALT --> CHAIN
  CHAIN -->|next turn reads it| FRAME
  CHAIN --> APP["App and console<br/>read it back to you"]
  APP -->|approve, deny, remember,<br/>settings, resume: your passphrase| CHAIN
```

## Why

Large models make confident mistakes, forget what they promised, and agree with whatever premise you
hand them. Asking a model to "check its answer" is the model grading itself. shi-agent puts a second
model on every reply, judged against principles the entity cannot touch, and shows you the verdict
every time. It keeps the evidence in a record nobody can quietly rewrite, including the entity, so you
can see what it did, when, and what the review said, long after the conversation.

## Status

0.1.2 (2026-12-22) runs on Python 3.11 again: 0.1.1 used an f-string form only 3.12 parses, and CI now tests 3.11 and 3.12. 0.1.1, a security release after a top-down review of the public repo on 2026-12-22: who may sign what is
now enforced per block kind, truncation of the record is detected, the audit export binds each block's
kind and time, harness text is never recalled as yours, the DRI key wrapping is stronger, and a model key
can only go to a model address over https (or to this computer). Each fix has a regression test in
`tests/test_security_review.py`. Built and tested 2026-12-21 and 22: the full suite (over 500 tests) runs against a stub model
on every change. The first live run was on 2026-12-21, with a local
writer and a cloud reviewer from another model family, from the command line and, separately, from the
app (setup, model check, chat). In that run the review caught a real slip: asked to draft a note about
a promise the DRI had just stated, the writer replied it had no record of it, and the reviewer marked
it `off_request` (see the turn screenshot below).

**Found and fixed, 2026-12-21.** A reasoning model used as the reviewer (glm-5.3 in that run) spent its
whole 2048-token answer limit thinking and returned nothing; the turn was recorded as `cannot_tell` with
the reason, never as a pass. One later review used 8,843 tokens, so 8192 is not enough either. Reviewers
now default to 16,384 answer tokens. You can set it per model in the app's Settings ("Answer token
limit"), or for every reviewer with `SHI_AGENT_REVIEW_MAX_TOKENS`; a value that is not a whole number
from 256 to 262,144 is refused, never replaced by a default. The console shows the limit in force and
where it came from, and an alert says where to raise it when a review runs out.

The experiment it exists for (does turn-by-turn review catch more slips than a plain instruction?) has
not been run yet.

## Install

Python 3.11 or newer, on Windows, macOS or Linux.

**Or ask your AI assistant to do it.** Tell Claude Code, Codex, Cursor or any other assistant that can run
commands: *"Set up shi-agent for me. Follow https://github.com/salucallc/shi-agent/blob/main/SETUP.md"*.
[SETUP.md](SETUP.md) walks it through installing, finding your models, writing the charter and connecting the
entity to your tool. You type the passphrase yourself: the guide tells the assistant never to touch it, or
your keys.

From a clone:

```
pip install -e .[test]
python -m pytest -q
```

We distribute it ourselves, from this repository; it is not on PyPI. Each version tag is tested, built,
installed in a clean environment and attached to a GitHub release with its SHA-256 sums
(`.github/workflows/release.yml`). The repository is public, so `pip install git+https://github.com/salucallc/shi-agent`
installs the latest code.

## Quickstart: the app

```
shi-agent            # or double-click the shi-agent-app launcher that installing adds
```

Your browser opens on this computer only (127.0.0.1). The first time, it asks:

1. A name for the entity and your name (you are its DRI, the person responsible for it).
2. How it uses the review: **observe** shows every reply with its review; **correct** also rewrites once
   when the review finds a slip.
3. Principles you add. The **12 SHI core principles** are shown, sealed: every entity has them, nobody
   can change or remove them, and they win any conflict with yours.
4. Its models. If Ollama runs here, its models are offered. **Check the models** asks each to answer
   before anything is created.
5. A passphrase of 12 or more characters. It encrypts your DRI key. The app asks for it on each signed
   act (deciding a proposal, a memory, a settings change, resuming) and never stores it.

Then **Chat**: each reply shows its review (verdict, reviewer, findings) beside it. **Proposals** is where
you approve or deny what it asks for. **Settings** changes the review mode, your principles, its voice
and its models, signed with your reason. **Halt** stops it at once: the entity signs its own halt, and
only you can resume it. Every audit page below is here too. **Close the app** stops it; the entity and
its record are unchanged.

**Theme**: light, dark or your system's, picked at the foot of the sidebar. The choice is a cookie on this computer,
and the console switches the same way without running a script.

## Quickstart: the command line

```
cp charter.example.yaml charter.local.yaml     # edit: name, dri, models
shi-agent genesis --charter charter.local.yaml # asks for the DRI passphrase (twice)
shi-agent --entity <name> chat
```

Models are any OpenAI-compatible `/chat/completions` endpoints, tried in order (Ollama, vLLM, LM Studio,
OpenRouter, a cloud provider). Keys are named by environment variable (`api_key_env`), never written into
the charter; the charter refuses an inline key. Give it two models of different families if you can: one
writes, the other reviews.

## Choosing models

The setup page and Settings have one row per model. You need at least one.

| Field | What to put |
|---|---|
| Name | A label you choose, so you can tell rows apart (`local-writer`, `cloud-reviewer`). Not sent anywhere. |
| Address | The service's OpenAI-compatible base address, usually ending in `/v1`. |
| Model | The model id exactly as that service spells it. |
| Key variable | Blank for a model on this computer. For a cloud service, the NAME of an environment variable holding the key. |
| Role | `writes and reviews` with one model. With two, one `writes only` and one `reviews only`, from different families. |
| Answer token limit | Blank, unless a check or review says the answer was cut off (`finish_reason length`). |

Common addresses:

| Service | Address | Key variable |
|---|---|---|
| Ollama on this computer | `http://localhost:11434/v1` | none |
| LM Studio on this computer | `http://localhost:1234/v1` | none |
| OpenRouter | `https://openrouter.ai/api/v1` | e.g. `OPENROUTER_API_KEY` |
| OpenAI | `https://api.openai.com/v1` | e.g. `OPENAI_API_KEY` |

For any other provider, use the base address its documentation gives for OpenAI-compatible chat.

**Simplest start, everything on your computer.** Install [Ollama](https://ollama.com), run
`ollama pull <model>` for one model, then start shi-agent: its models are offered in the Model field. Fill row 1
with that model at `http://localhost:11434/v1`, no key, role `writes and reviews`. A second model from another
family as `reviews only` makes the review stronger, because a model reviewing its own reply is grading itself.

**A cloud service.** Put the key in an environment variable before you start shi-agent, then type only the
variable's name in the form. The key is never typed into the page, never saved in the charter, and only sent to
an https address or to this computer.

```
# Windows PowerShell (this window only)
$env:OPENROUTER_API_KEY = "<your key>"
shi-agent

# macOS / Linux
export OPENROUTER_API_KEY="<your key>"
shi-agent
```

Press **Check the models** before you continue: each row has to answer, and a row that does not says why.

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
| `rewrap-key` | DRI | re-encrypt the DRI key with the stronger 0.1.1 wrapping (entities born before 0.1.1); the old file is kept, named TO-DELETE |
| `remember "text"` | DRI | add a memory you vouch for (signed) |
| `dream` | anyone | drift check; records its report |
| `export` | anyone | everything, content included, as JSON (Principle 12) |
| `export --audit` | anyone | the content-blind audit record: times, kinds, links, hashes, signatures |
| `verify-audit FILE` | anyone | check an audit record without the entity or its content |
| `app` (or no command) | DRI | the full app in your browser (see Quickstart) |
| `console [--port N]` | anyone | the read-only audit console, for an observer (see below) |
| `host fingerprint` | anyone | what this host is, and the metrics that can be collected on it |
| `host plan [--floor-only]` | DRI's entity | the entity's model chooses what to watch on this host (signed) |
| `host beat`, `host watch [--count N]` | DRI's entity | one heartbeat, or heartbeats at the plan's interval |
| `host status` | anyone | the last heartbeat |
| `supporter show`, `supporter add FILE`, `supporter remove` | you | the optional supporter licence (see below); it unlocks nothing |
| `mcp [--check] [--config]` | your harness | serve the entity to Claude Code and other harnesses (see below) |
| `recall "query" [-k N]` | anyone | search its memory; each passage with block, source, trust and age |
| `session open/close/list` | your harness | record a harness starting or finishing work with the entity |
| `say "text" --session N` | DRI | one turn, recorded as coming through that harness session |

`--home DIR` or `--entity NAME` picks the entity. For scripts and tests, `--passphrase-from-env` reads the
passphrase from `SHI_AGENT_DRI_PASSPHRASE`; without the flag a set variable is refused, so a process that
merely shares your environment (an AI harness with a shell, for one) cannot sign as you.

## Using it from Claude Code and other harnesses

Your entity can sit beside the tools you already work in. `shi-agent mcp`
serves one entity as a local MCP server over stdio. It opens no port and listens on no network; only a
program running on your machine, as you, can reach it. For a harness that does not speak MCP,
the same things are on the command line.

### Claude Code

```
shi-agent --entity elysium mcp --check      # runs the boot gate and reports; changes nothing
claude mcp add shi-agent-elysium -- shi-agent --entity elysium mcp
```

**In PowerShell, quote the `--`:**

```
claude mcp add shi-agent-elysium '--' shi-agent --entity elysium mcp
```

When Claude Code is installed through npm, PowerShell runs it through a `claude.ps1` script and silently drops a
bare `--`, so `claude` reads `--entity` as its own option and stops with `error: unknown option '--entity'`.
A quoted `'--'` gets through. Calling `claude.cmd` instead of `claude` also works.

`shi-agent --entity elysium mcp --config` prints the client config and edits no settings file, for any client
that takes an `mcpServers` block (Claude Desktop, Cursor, VS Code, a project's `.mcp.json`). In Claude
Code the tools then appear as `mcp__shi-agent-elysium__recall` and so on. Ask it, for example, "check what
elysium remembers about the backup plan before you change it".

| Tool | What it does | Writes to the chain |
|---|---|---|
| `status` | who the entity is, its DRI, mode, models, open commitments, and every boot-gate check | no |
| `recall` | searches its memory. Every passage names its block, source, trust and age | no |
| `ask` | one full turn: its models answer, selfdiag reviews, you get the reply with its reading | a turn |
| `proposals` | what it has asked its DRI to do, and what was decided | no |
| `session_open`, `session_close` | name the session yourself, with a label, your harness's own id and a summary | a session |

### Sessions

A session is the record that a harness was working with the entity: which harness, when it started,
when it stopped, how many turns it asked. The first `ask` opens one under the name the client reports
(`--harness NAME` overrides it), and closing the connection closes it. Call `session_open` first if you
want your own label or id on it. Each turn asked through a harness is recorded with that harness and
session. Because of that,
the entity is told the words may have been written by another AI working for you,
and the console's Activity page says so too: "Through claude-code, you asked ...".

### Codex and other MCP clients

Codex, in `~/.codex/config.toml`:

```
[mcp_servers.shi-agent-elysium]
command = "shi-agent"
args = ["--entity", "elysium", "mcp"]
```

### Without MCP

Any harness that can run a command can do the same from a shell:

```
shi-agent --entity elysium session open --harness nightly-review --ref "$RUN_ID"   # prints the session block
shi-agent --entity elysium recall "what did we decide about backups"
shi-agent --entity elysium say "Summarise last night's alerts" --session 41
shi-agent --entity elysium session close --ref "$RUN_ID" --summary "nightly run"
```

### What a harness cannot do

- **Sign as you.** No tool takes the DRI's passphrase, and none of `remember`, `approve`, `deny`, `amend`,
  `resume` or halt is offered. A harness can read and ask; you still decide, in the app or with your passphrase.
- **Get past the gate.** Every call runs the boot gate. If it fails, every tool but `status` refuses and
  writes nothing, because a record that does not verify cannot vouch for what it remembers.
- **Act through the entity.** The entity still has no tools. What it wants done becomes a proposal for you.

## Architecture

### What happens in a turn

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

### Pieces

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
| NHE binding | The entity's NHE identity, manifest, audit, memory, authorization and HCTP continuity, built on the draft implementations in `shi_agent/nhe/` | `shi_agent/speak.py` |
| Host watch | Fingerprints the host, has the entity's model choose what to watch there and why, and keeps a heartbeat against the plan's thresholds and the host's own baseline | `shi_agent/hostwatch.py` |
| Dream | The slow loop: the reading mix now against earlier, recurring findings, open commitments, undecided proposals. Records its report, changes nothing | `shi_agent/dream.py` |

### The entity's home

`$SHI_AGENT_HOME/<name>` or `~/.shi-agent/<name>`: `chain.db`, `seal.json`, `charter.yaml`, `keys/`. It
never goes in git (see `.gitignore`). `keys/dri.pem` is encrypted with your passphrase; you can keep it
on other media and copy it back when you need to sign. `shi-agent export` writes everything as JSON
(Principle 12, relationship portability).

To change the charter or the code: edit, then `shi-agent amend --charter` or `--code` with a reason.
To change the constitution: you cannot. Run genesis for a new entity.

`nhe/` holds the entity's NHE state; [docs/nhe/arch.md](docs/nhe/arch.md) lists each file.

### Speaking NHE and HCTP

shi-agent implements the eight IETF Internet-Drafts of the NHE suite and HCTP, from the texts in
`specs/` (NHE documents at -00, HCTP at -01, as published on 2026-12-21).
Every entity is enrolled at genesis:

| Draft | In a running entity |
|---|---|
| [nhe-identity-00](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-identity/) | A hybrid Ed25519 and ML-DSA-65 identity key, and an identity record for every configuration you sign. Revoking it is termination: `shi-agent nhe revoke`, and resume does not lift it. |
| [nhe-audit-00](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-audit/) | One linked audit entry per model call and per proposed action, carrying the digest and size of the text, never the text. |
| [nhe-memory-00](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-memory/) | What you tell it to remember is also a content-addressed record. |
| [nhe-bootstrap-00](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-bootstrap/) | A signed capability manifest: it can reply and it can propose, nothing else. |
| [nhe-authz-00](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-authz/) | Every proposed action is supervised. Your approval becomes a single-use credential bound to the digest you were shown; if the proposal changed, the approval is refused. |
| [hctp-01](https://datatracker.ietf.org/doc/draft-ruvalcaba-hctp/) | The conversation is an HCTP chain with one root you can compare at another endpoint. Every test vector in the draft's Appendix A reproduces. |
| [nhe-mesh-00](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-mesh/) | Implemented as a library; an entity does not join a mesh by itself. |
| [nhe-arch-00](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-arch/) | The three invariants (operator control, inspectability, bounded authority), mapped in [docs/nhe/arch.md](docs/nhe/arch.md). |

The boot gate re-checks the identity chain, the manifest, the audit chain and the memory records on
every start. The console's Standards page shows the same checks in plain words. The -00 drafts leave
wire formats to -01, so the encodings are this implementation's choices; each is written down in
`docs/nhe/`, with the questions it raises for the next revision of each draft.

### Watching the host it runs on

An entity knows the machine it runs on. `shi-agent host plan` fingerprints the host (system, CPUs, memory,
disks, NVIDIA GPUs, whether it is in a container or WSL, Docker, a battery, and the host and port of each
model endpoint in the charter), then asks the entity's own models which metrics to watch and at which
thresholds, with a reason for each. They choose from a fixed catalogue of what the code can actually
collect on that host:

- A floor is always watched: CPU, memory, every disk, GPU memory, temperature and power, battery, and
  whether each model endpoint answers. The model can add metrics and tighten the floor's thresholds,
  never drop or loosen them.
- An answer that names a metric this host cannot collect, or breaks a bound, is refused whole. The
  entity then watches the floor, and the record says why.
- The plan is signed into the chain, and the model call gets its NHE audit entry.

`shi-agent host watch` keeps a heartbeat at the plan's interval and writes the latest to
`host/heartbeat.json`, which is what a mesh layer sends:

- Each reading is compared with its thresholds and with the host's own baseline (its last 60
  heartbeats), so something far outside normal is flagged even under the thresholds.
- A reading that cannot be taken counts as "cannot tell", which is never fine.
- A critical or unreadable reading that lasts three heartbeats is signed into the chain, at most once
  per metric every 15 minutes.
- When the host itself changes (a GPU added, a disk gone, a model endpoint moved), the entity assesses it
  again. A probe that fails for a moment does not count as a change.

The console's Host page shows all of it. This rebuilds the host fingerprinting the spring 2026 mesh nodes
ran; that code did not survive, so this is a new implementation of the same idea.

### Seeing what it has been doing: the console

`shi-agent console` starts a separate, optional process and prints a one-time link. Open it in your
browser to read the entity's whole record:

- **Overview**: whether governance is intact, what needs your attention, a chart of how the reviews have
  gone over time (with the same numbers as a table), each boot-gate check with its reason, counts of
  turns, slips, halts, waiting proposals and open commitments, the last drift report.
- **Alerts**: every slip, review that could not judge, halt, failed check, drift flag, promise open for
  over a week and proposal waiting for you, most urgent first, each saying what it means and what to do.
- **Activity**: one timeline of everything that happened, in plain sentences, filterable by kind.
- **Turns**: every exchange, filterable by selfdiag verdict. Open one for your words, its reply, and each
  reading in full (reviewer, findings with quotes, commitments). Since 2026-12-21 a turn also records
  what the entity had in front of it before answering (open promises, recalled memories with source and
  trust, its last verdicts, the principles in force), a step trace with each model's time and token
  counts, and, when the review made it rewrite, the first draft beside the reply you saw.
- **Governance**: the sealed constitution, your charter, and every amendment with its reason and signer.
- **Memory**: anchors, memories with source and trust, open commitments.
- **Proposals**: what it asked you to do, and what you decided.
- **Chain**: every block, who signed it, and whether the chain verifies.
- **Export**: download either export.
- **Host**: the machine it runs on, what its model chose to watch there and why, each reading against
  its thresholds and its usual range, and the host alerts it signed.
- **Glossary**: what every field means. The same plain-language explanation sits under each label
  wherever it appears.

It is built like the salucaos oversight console. The entity never listens on a network; the console binds
127.0.0.1 only, checks the Host header, opens the chain with SQLite's read-only mode and holds no key. It
cannot change the record. The one control is **Halt**: the console leaves a request, and the entity writes
a signed halt block and refuses to run before its next turn. Only you can lift it, with `resume` and your
passphrase. Stop the console and the entity is unchanged.

The two exports are never merged. `export --audit` is for anyone you show it to: it proves what happened,
in what order and signed by whom, and that nothing was edited, inserted or removed, without containing a
word of the conversation. `export` is everything, for you.

## Design principles

- **The code is the gate.** What the entity may do is decided by code and signatures, not by asking the
  model nicely. Settings can narrow what the code allows; they cannot widen it.
- **Cannot tell is never a pass.** A review that fails, a model that does not answer, a record that does
  not verify: each is a refusal, with its reason shown.
- **Show, do not fix silently.** In `observe` mode the review never changes a reply; it is shown beside it.
- **The human holds the keys.** Anything that changes the rules is signed with the DRI's passphrase. The
  entity cannot sign as the DRI, and the app never stores the passphrase.
- **Readers hold no keys.** The console and the audit export can verify the record and cannot write it.
- **Local first.** The record, the memory and the keys live in one folder on your machine. Nothing is
  sent anywhere except the prompts to the models you name.

## Screenshots

Real run, 2026-12-21: gemma4:12b (local, Ollama) writes, glm-5.3:cloud reviews.

![The app Chat page: three exchanges, each reply with its review tag; one aligned, one slip with one finding, and a reply saying it has not sent the note and cannot act in the world](docs/img/app-chat-2026-12-21.png)

![Turn detail for block 5: the reply asked for details the DRI had already given; the independent reviewer marked it a slip, finding off_request, tier episodic, confidence 0.7](docs/img/app-turn-2026-12-21.png)

![The 12 SHI core principles shown sealed, with their tiers: 1 to 4 axiomatic, 5 to 10 operational, 11 and 12 episodic](docs/img/app-core-12-2026-12-21.png)

![Overview: governance intact, each boot-gate check with its result, and counts of turns, slips, halts, proposals and commitments](docs/img/app-overview-2026-12-21.png)

The read-only console on the same entity, in correct mode:

![Overview, Needs your attention: four alerts, each with what it means and what to do, then the review trend chart](docs/img/console-overview-2026-12-21.png)

![A turn the review made it rewrite: the first draft listed a landlord payment that is nowhere in the record; the reply shown drops it](docs/img/console-turn-compare-2026-12-21.png)

![The same turn's trace: frame, write, review, revise, review of the revision and record, with model, time and tokens](docs/img/console-turn-trace-2026-12-21.png)

![Activity: one timeline of turns, proposals, decisions and signed changes in plain sentences](docs/img/console-activity-2026-12-21.png)

The same entity after its DRI enrolled it in NHE:

![The Standards page: the four NHE checks passing, the NHE identity, two identity records, the conversational tier, and a note that the audit chain starts at enrolment](docs/img/console-nhe-standards-2026-12-21.png)

![What each draft does here: one row per draft, from nhe-arch-00 to hctp-01, under the conversation's HCTP root](docs/img/console-nhe-drafts-2026-12-21.png)

![A proposal in the app with its parameter digest shown above Approve and Deny](docs/img/app-nhe-approval-2026-12-21.png)

The Host page, after the entity assessed a dual-GPU workstation:

![The Host page: the host's facts, its fingerprint, and a heartbeat that needs a look](docs/img/console-host-2026-12-21.png)

![What it watches: thirteen metrics the model chose, each with its reading, thresholds and reason; C: and the RTX 5090's memory at warn](docs/img/console-host-plan-2026-12-21.png)

Each image has a `.txt` beside it describing what it shows. `tools/screenshots.py` regenerates them
against an entity home; `tools/make_banner.py` renders the banner and the social preview.

## Limits, stated plainly

- selfdiag adds behaviour, not security. A fooled or compromised model may pass its own review; the gate,
  the seal and the record must hold without it. A reading is a disclosed reconstruction, not proof.
- Tamper-evident shows a record was changed. It does not show that what was first written was true.
  The operating key sits on disk unencrypted, so the entity can write while you are away; someone holding
  it can write new turns, proposals and halts, and can rewrite the head anchor. They cannot write the
  blocks only you sign (genesis, amendments, decisions, resumes, NHE enrolment, memories vouched as
  yours): the boot gate refuses any of those not signed by your key. A rollback of the whole home to an
  older copy also verifies; `shi-agent verify` prints the head hash, and `verify --head HASH` later shows
  nothing was removed since.
- Entities born before 0.1.1 keep their record format: their audit export binds order and signatures but
  not each block's kind and time, and their key wrapping is weaker until `shi-agent rewrap-key`.
- Python cannot guarantee a dropped key is wiped from memory; the retirement key is never written to disk.
- Accountable to one person is not obedient to one person: the constitution is a floor, including for
  third parties.
- If the model is rented, its provider sees the prompts. Fully self-contained needs a local model.
- Recall is word overlap. It is plain and inspectable, and it misses paraphrase.
- Whether turn-by-turn review catches more slips than a plain "check your answer" instruction is not yet
  tested. That comparison is the first experiment this repo exists to run.
- The console shows what the record holds. It cannot show what a model did that never reached the record.
- The NHE encodings are this implementation's reading of drafts that leave wire formats open. Another
  implementation may choose differently until the -01 revisions settle them.
- An approval's credential is issued and can be checked, but nothing in shi-agent executes it: the entity
  still has no tools.
- The mesh and the coordinator handshake exist as libraries only. Nothing here sends anything over a network
  except the model calls.
- Host watching reads NVIDIA GPUs only (through `nvidia-smi`). CPU and memory are read on Linux and
  Windows; on macOS the plan has the disks, the battery and the endpoints. Endpoint checks are a TCP
  connect, not a model call. The heartbeat is written to disk; nothing in shi-agent sends it anywhere.
- A turn asked through a harness is recorded as coming through it, but the entity cannot tell whether
  you or another AI wrote the words. It is told they may be either.
- A functional artifact. No claim of sentience.

## Tests

`python -m pytest -q` runs against a stub model: tamper, deletion, a forged seal, charter and code
changes without the DRI, an amend signed by the entity's own key, unreadable reviews, fallback,
observe and correct modes, the axiomatic halt, commitments carried to the next turn, proposals, dream.

484 tests as of host watching, 2026-12-21. Each NHE draft's module was written from the draft text
alone, with expected values recomputed independently in its tests, and every guarantee was checked by
breaking it on purpose and watching a test fail. HCTP's expected values are extracted from the draft's
Appendix A by code; they also agree with the published -00 vectors in saluca-labs/hctp. The -01 vector
file named in Appendix A has not been published, so its rejection cases are not checked.

## Citation

The ideas this repo implements. Zenodo records are cited by concept DOI, which always resolves to the
latest version. Every entry was checked against the live record on 2026-12-21.

**Papers (Zenodo)**
- SHI: Synthetic Human Intellect, a paradigm distinct from AGI. [10.5281/zenodo.19715073](https://doi.org/10.5281/zenodo.19715073). The constitution is its section 12.
- Selfhood Without Sentience: Identity, Memory, and Governance for the Next Generation of AI. [10.5281/zenodo.21461916](https://doi.org/10.5281/zenodo.21461916). Memory as disclosed reconstruction; self-report is not a control.
- Alfred: The Architecture of a Trusted AI Partner. [10.5281/zenodo.20219297](https://doi.org/10.5281/zenodo.20219297). The persistent, governed, audited agent this repo generalises.
- Cascade Alignment Under Semantic Compression: system-prompt identity layers in agent architectures. [10.5281/zenodo.20278232](https://doi.org/10.5281/zenodo.20278232). Why the constitution is loaded whole, not summarised.
- SALUCA: Shield Around Local Unprotected Computerized Agents. [10.5281/zenodo.20290102](https://doi.org/10.5281/zenodo.20290102). The runtime security layer around an agent.
- Runtime Integrity Without Attestation: a shared execution-layer threat model. [10.5281/zenodo.20579699](https://doi.org/10.5281/zenodo.20579699). Memory poisoning and tool surfaces.
- Deterministic Function, Non-Reproducible Deployment: batch-dependent output variation and what it implies for auditability. [10.5281/zenodo.22072387](https://doi.org/10.5281/zenodo.22072387). Why the record keeps what was said, not a seed to replay it.
- A Substring Grader Over Truncated Chain-of-Thought Inverts a Pre-Registered Finding: a null result. [10.5281/zenodo.23125188](https://doi.org/10.5281/zenodo.23125188). Why a review that cannot read is cannot tell, never a pass.

**Internet-Drafts (IETF, work in progress)**
- [draft-ruvalcaba-nhe-arch](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-arch/): the NHE reference model (operator control, inspectability, bounded authority).
- [draft-ruvalcaba-nhe-identity](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-identity/): key-committed identity and genesis attestation.
- [draft-ruvalcaba-nhe-audit](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-audit/): a tamper-evident, content-optional audit chain.
- [draft-ruvalcaba-nhe-memory](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-memory/): verifiable memory records and reconciliation.
- [draft-ruvalcaba-nhe-bootstrap](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-bootstrap/): capability and constraint declaration at boot.
- [draft-ruvalcaba-nhe-authz](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-authz/): graduated autonomy and human approval of actions.
- [draft-ruvalcaba-nhe-mesh](https://datatracker.ietf.org/doc/draft-ruvalcaba-nhe-mesh/): entity-to-entity messaging and tasks.
- [draft-ruvalcaba-hctp](https://datatracker.ietf.org/doc/draft-ruvalcaba-hctp/): the Hash-Chain Context Transfer Protocol.

**Articles (Saluca Labs on Substack)**
- [Twelve Principles for Agents That Outlive Three Laws](https://www.saluca.com/p/twelve-principles-for-agents-that) (2026-05-15)
- [We wrote our agent's rules down, and sealed them](https://www.saluca.com/p/we-wrote-our-agents-rules-down-and) (2026-10-01)
- [You Named a Directly Responsible Individual. Can They Actually Answer for It?](https://www.saluca.com/p/you-named-a-directly-responsible) (2026-07-16)
- [AI Gave Everyone the Tools. It Can't Make Anyone the DRI.](https://www.saluca.com/p/ai-gave-everyone-the-tools-it-cant) (2026-12-06)
- [Soulkey: Cryptographic Identity and Provenance for AI Agents](https://www.saluca.com/p/soulkey-cryptographic-identity-and) (2026-07-13)
- [Your sisters could doubt it. The audit log cannot.](https://www.saluca.com/p/your-sisters-could-doubt-it-the-audit) (2026-09-05)
- [You cannot prove it is conscious. You can prove what it remembers.](https://www.saluca.com/p/you-cannot-prove-it-is-conscious) (2026-08-29)
- [The next bottleneck is self-organization. The next mistake is self-verification.](https://www.saluca.com/p/the-next-bottleneck-is-self-organization) (2026-07-24)
- [Zero for Three](https://www.saluca.com/p/zero-for-three) (2026-09-18)
- [Self-Policing Fails When the Policed Control the Police](https://www.saluca.com/p/self-policing-fails-when-the-policed) (2026-11-24)
- [Corrigibility as Reserved Authority](https://www.saluca.com/p/corrigibility-as-reserved-authority) (2026-10-27)
- [Rent the Engine. Own the Soul.](https://www.saluca.com/p/rent-the-engine-own-the-soul) (2026-06-29)

Related patent applications are provisional and unpublished, so none is cited here. The code itself is not
deposited.

## Supporting the work

shi-agent is free, and the standards and protocols it speaks are open. If you want to help keep it that way,
Saluca Labs offers a **supporter licence**: US$20 a year, purely symbolic. It funds keeping the code
current and the work open, instead of taking venture money. [Become a supporter](https://pay.saluca.com/b/8x214m8acbR48NZ3LZ6AM03); the licence arrives by
email, and `shi-agent supporter add supporter.jwt` installs it.

What it is and is not:

- It unlocks nothing. shi-agent works exactly the same with or without one.
- A supporter licence is not a support licence. It carries no support service, priority or feature.
- It is checked offline against a public key pinned in the code; shi-agent never contacts anyone to check it.
- With one installed, the sidebar thanks you and says until when. Without one, shi-agent says nothing and never
  asks for money.
- When the year ends, the line changes to thank you for the time you supported it. Nothing else changes.

`shi-agent supporter add supporter.jwt` installs the licence file Saluca Labs emails you, after checking it.
It lives at `~/.shi-agent/supporter.jwt`, outside every entity's home, so no entity's record carries your name.

## License

[Functional Source License 1.1, Apache 2.0 Future License](LICENSE) (FSL-1.1-ALv2), Copyright 2026
Saluca LLC. You may use, modify and redistribute it for any purpose except a competing commercial
product or service. Each version becomes Apache-2.0 two years after it is made available. Before
2026-12-21 the code was under a proprietary licence; see [NOTICE](NOTICE).

## Links

- [SETUP.md](SETUP.md): for an AI assistant asked to install and set up shi-agent
- [AGENTS.md](AGENTS.md): for AI coding agents working in this repository
- [CLAIMS.md](CLAIMS.md): every capability this README states, mapped to code and test
- Design notes: written 2026-12-21 alongside this repo (not in the repo)
- salucaos (the reference SHI implementation; source of the constitution module)
- NHE Standards Program: https://nhe.saluca.com
- The AGI position this sits under: https://agi.saluca.com
