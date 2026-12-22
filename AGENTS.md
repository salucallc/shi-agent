# AGENTS.md

Instructions for AI coding agents working in this repository.

## What this is

A Python package that runs one self-aligning SHI entity on one machine: a sealed constitution (the 12
SHI core principles), a signed SHA-512 hash chain in SQLite for memory and audit, a second-model review
(selfdiag) of every reply, DRI-signed changes, a browser app and a read-only audit console. The entity
has no tools: it proposes, the DRI decides.

## Read in this order

1. [README.md](README.md): "How it works", then "Architecture" and "Limits, stated plainly".
2. [shi_agent/home.py](shi_agent/home.py): `gate_report()` and `open_entity()`, the boot gate. Everything
   else assumes it passed.
3. [shi_agent/agent.py](shi_agent/agent.py): `turn()`, one exchange end to end.
4. [shi_agent/selfdiag.py](shi_agent/selfdiag.py): the review prompt, `parse_reading()`, `severity()`.
5. [shi_agent/chain.py](shi_agent/chain.py) and [shi_agent/dri.py](shi_agent/dri.py): the record and the
   acts only the DRI can sign.
6. [shi_agent/app.py](shi_agent/app.py) and [shi_agent/console.py](shi_agent/console.py): the two web
   surfaces.
7. [shi_agent/speak.py](shi_agent/speak.py) and [docs/nhe/arch.md](docs/nhe/arch.md): how an entity
   speaks the NHE drafts and HCTP. The draft implementations are in `shi_agent/nhe/`, one module per
   draft, written from the texts in `specs/`.
8. [shi_agent/hostwatch.py](shi_agent/hostwatch.py): the host fingerprint, the model-chosen metric
   plan with its floor, and the heartbeat.
9. [shi_agent/harness.py](shi_agent/harness.py) and [shi_agent/mcpserver.py](shi_agent/mcpserver.py):
   how Claude Code and other harnesses reach an entity (sessions, recall, `ask`) over local stdio MCP.

## Rules that are not style

- **Never edit the 12 principles.** `shi_agent/constitution.py` is pinned by SHA-512 in
  `tests/test_shi_agent.py`. The DRI's principles are additions in the charter; the core 12 win any
  conflict, and both prompts say so (`home.PRECEDENCE`).
- **Cannot tell is never a pass.** A failed or unparseable review is `cannot_tell`; do not default it.
- **The console holds no key.** It opens the chain with SQLite `mode=ro`. Do not give it a write path.
- **The passphrase is used once.** No surface may store, log, echo or redirect it; `tests/test_app.py`
  scans every file and the logs for it.
- **Changing any `.py` under `shi_agent/` changes the code hash.** A live entity then refuses to start
  until its DRI runs `shi-agent amend --code`. That is the design, not a bug.
- **Every action is supervised.** `speak.AUTHZ_POLICY` maps every sensitivity to supervised. Do not
  make anything autonomous without the DRI's decision on graduated autonomy.
- **An NHE module follows its draft text.** Where the draft is silent, make one choice and write it,
  with the section it fills, in that draft's note under `docs/nhe/`.
- **The host floor only tightens.** `hostwatch.catalogue()` floors are the least that is watched; a
  model's plan may add and tighten, never drop or loosen. A probe that fails records None and its name
  in `unknown`; never give it a default.
- **A harness never signs as the DRI.** `mcpserver.TOOLS` offers no DRI act and no tool takes a
  passphrase; every call runs the boot gate first. Keep the server stdio only: no port, no HTTP path.
- **Dark mode is an exception, kept honest.** UI-STANDARD.md 2.1 forbids it on product surfaces; Cristian asked for
  it here (2026-12-22). Every colour stays a token: dark values live only in `static/theme-dark.css`, and
  `tests/test_theme.py` re-measures their contrast. The switch is links and a cookie, so the console still runs no script.
- **No em or en dashes** in code, docs or output.

## Checks

```
python -m pytest -q
python <ci-shared>/tools/gate.py run --repo . --base-ref origin/main --repo-slug salucallc/shi-agent
```

The merge gate must be green before a push. Every capability sentence in README.md needs a row in
[CLAIMS.md](CLAIMS.md) naming its code and its test.
