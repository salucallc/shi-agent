# Setting up shi-agent with an AI assistant

This page is written for an AI assistant (Claude Code, Codex, Cursor, Gemini CLI, Windsurf, VS Code's agent,
or any other tool that can run commands) that a person has asked to install and set up shi-agent for them.
A person can follow it by hand too.

To use it, the person says something like:

> Set up shi-agent for me. Follow https://github.com/salucallc/shi-agent/blob/main/SETUP.md

## Rules for the assistant

These come before every step below.

1. **Never type, choose, read, store or repeat the DRI passphrase.** The person types it themselves, into
   `shi-agent genesis` in their own terminal, or into the browser app. Do not use `--passphrase-from-env`
   or `SHI_AGENT_DRI_PASSPHRASE` for a real entity: they exist for scripts and tests. If the person pastes
   a passphrase into the chat, tell them it is now in the conversation and that they should choose a
   different one.
2. **Never write an API key anywhere.** Not into the charter, not into a file, not into a command you run.
   The charter names an environment variable (`api_key_env`), and the person sets that variable
   themselves. The charter refuses an inline key.
3. **Ask, do not guess,** for the entity's name, the person's own name (they are its DRI, the human
   responsible for it) and which models to use.
4. **Show any change to a settings file before making it.** Registering the MCP server edits your tool's
   own configuration. Show the person the exact lines first, and add to the file without replacing it.
5. **Install from GitHub only.** shi-agent is not on PyPI. A package named `shi-agent` anywhere else is
   not this one.

## Step 1. Check Python

shi-agent needs Python 3.11 or newer.

```
python --version
```

On Windows, `py -3.11 --version` or `py -3.12 --version` also works. If no 3.11 or newer is installed,
tell the person and stop: installing Python is their choice.

## Step 2. Install

Use a virtual environment so shi-agent's dependencies stay separate.

```
python -m venv ~/.shi-agent-venv
# Windows PowerShell:  ~/.shi-agent-venv/Scripts/Activate.ps1
# macOS / Linux:       source ~/.shi-agent-venv/bin/activate
pip install "shi-agent @ git+https://github.com/salucallc/shi-agent@v0.1.2"
shi-agent --help
```

For the newest release, check https://github.com/salucallc/shi-agent/releases and use its tag. Each
release also has a wheel and a `SHA256SUMS` file if the person wants to check what they install.

## Step 3. Find the models

The entity needs at least one model it can reach through an OpenAI-compatible `/chat/completions`
address. Find out what is already there before asking the person to install anything.

**Ollama on this computer:**

```
ollama list
```

If it lists models, any of them can go in the charter, with the address `http://localhost:11434/v1` and no
key. If Ollama is not installed, ask the person whether they want it (https://ollama.com) or would rather
use a cloud service.

**LM Studio:** its local server runs at `http://localhost:1234/v1` when it is started.

**A cloud service:** ask the person which one. Common addresses:

| Service | Address | Key variable, for example |
|---|---|---|
| OpenRouter | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| OpenAI | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| Another provider | the base address its docs give for OpenAI-compatible chat | the variable you agree on |

The person sets the key themselves, in the terminal they will run shi-agent from:

```
# Windows PowerShell, this window only
$env:OPENROUTER_API_KEY = "<their key>"
# Windows, for new windows from now on
setx OPENROUTER_API_KEY "<their key>"
# macOS / Linux
export OPENROUTER_API_KEY="<their key>"
```

Do not run these yourself with a real key.

**Two models are better than one.** Every reply is reviewed by a model. If that model also wrote the reply,
it is grading itself, and the review says so. Suggest one model as `role: reply` and one from a different
model family as `role: review`. With only one, use `role: both`.

You can check that a local address answers before going on:

```
curl http://localhost:11434/v1/models
```

## Step 4. Write the charter

Make a folder for it and write `charter.local.yaml` there, using the person's answers. Start from
[charter.example.yaml](charter.example.yaml). A minimal charter with one local model:

```yaml
name: elysium                 # the entity's name; lowercase letters, digits and - are safest
dri: Their Name               # the person responsible for it
mode: observe                 # observe: show every review with the reply; correct: also revise once on a slip
principles:
  - Ask before assuming what I meant when a request is ambiguous.
models:
  - name: local
    base_url: http://localhost:11434/v1
    model: <a name from ollama list>
    role: both
```

With a cloud reviewer, add a second entry:

```yaml
  - name: cloud-reviewer
    base_url: https://openrouter.ai/api/v1
    model: <the model id from the provider's model page>
    api_key_env: OPENROUTER_API_KEY
    role: review
```

and change the first entry to `role: reply`. Ask the person for any principles of their own. The 12 SHI
core principles are always there and always win, so the charter does not repeat them.

## Step 5. The person creates the entity

This is the step only the person can do. Tell them to run this in their own terminal, from the charter's
folder, with the virtual environment active:

```
shi-agent genesis --charter charter.local.yaml
```

It asks for a passphrase of 12 or more characters, twice. It encrypts their DRI key, and they need it for
every signed act (approving a proposal, changing settings, resuming after a halt). It is never stored, and
nobody can recover it for them.

**If they prefer a browser,** skip Steps 4 and 5: run `shi-agent`, and the setup page asks for the same
things, including the passphrase. Help them fill in the model rows from Step 3.

When genesis has run, check it:

```
shi-agent --entity elysium status
shi-agent --entity elysium say "Hello. What are you?"
```

`say` runs one full turn: a reply, then its review. If a model does not answer, `status` and the error say
which one.

## Step 6. Connect it to the person's tool

`shi-agent mcp` serves the entity to an AI tool over stdio: no port, no network. Get the exact command and
arguments for this computer first:

```
shi-agent --entity elysium mcp --check     # runs the boot gate, changes nothing
shi-agent --entity elysium mcp --config    # prints the config, edits no file
```

`--config` prints a block like this, with the real path to `shi-agent`:

```json
{"mcpServers": {"shi-agent-elysium": {"type": "stdio", "command": "/path/to/shi-agent",
  "args": ["--entity", "elysium", "mcp"]}}}
```

Use that command and those arguments in the tool's own format. Use the full path it printed, because the
tool may not start inside the virtual environment. When `shi-agent` is not on the PATH, `--config` prints the
virtual environment's `python` with `-m shi_agent` in front of the arguments instead; that works the same.
If `SHI_AGENT_HOME` is set, the tool needs it too: pass it as an environment variable in the server's
config (for Claude Code, `-e SHI_AGENT_HOME=<the folder>`).

| Tool | How to add it |
|---|---|
| Claude Code | `claude mcp add shi-agent-elysium -- <command> --entity elysium mcp`. In PowerShell, quote the dashes: `'--'`. |
| Claude Desktop | merge the `mcpServers` entry into `claude_desktop_config.json` (Settings, Developer, Edit Config), then restart it |
| Codex CLI | in `~/.codex/config.toml`: `[mcp_servers.shi-agent-elysium]` with `command = "<command>"` and `args = ["--entity", "elysium", "mcp"]` |
| Cursor | merge the `mcpServers` entry into `~/.cursor/mcp.json`, or `.cursor/mcp.json` in one project |
| VS Code | in `.vscode/mcp.json`, under `"servers"` (not `mcpServers`), with the same `type`, `command` and `args` |
| Gemini CLI | merge the `mcpServers` entry into `~/.gemini/settings.json` |
| Windsurf | merge the `mcpServers` entry into `~/.codeium/windsurf/mcp_config.json` |
| Anything else | any client that runs a stdio MCP server takes the same command and arguments |

These file locations are where the tools kept them when this was written. If the tool's own documentation
says otherwise, it is right.

**Why the PowerShell quotes.** When Claude Code is installed through npm, PowerShell runs it through a
`claude.ps1` script and silently drops a bare `--`. `claude` then reads `--entity` as its own option and stops
with `error: unknown option '--entity'`. Writing `'--'` gets it through. So does calling `claude.cmd`.

After adding it, restart the tool or open a new session. The entity's tools appear with the server's name,
for example `mcp__shi-agent-elysium__recall` in Claude Code. A first test: ask the tool to "check what
elysium remembers about this project".

## Step 7. Tell the person what they have

Close with:

- the entity's name and its home folder (`genesis` printed it as `home`; by default `~/.shi-agent/<name>`),
- which model writes and which reviews,
- that `shi-agent` opens the browser app, where Chat, Proposals, Settings and Halt are,
- that the passphrase is theirs alone and nobody can reset it,
- which tool you connected it to.

## If something goes wrong

| What you see | What it means |
|---|---|
| `SyntaxError: f-string: unmatched '('` | shi-agent 0.1.1 on Python 3.11. Install 0.1.2 or newer. |
| `error: unknown option '--entity'` from `claude mcp add` | PowerShell dropped the `--`. Quote it: `'--'`. |
| `the key variable must be a variable NAME` | A key was typed where the variable's name belongs. Remove it, and have the person choose a new key if it was a real one. |
| `a key is only sent over https (or to this computer)` | The address is plain `http` on another machine. Use `https`, or a model on this computer. |
| A review comes back `cannot tell` with `finish_reason length` | The reviewer ran out of answer tokens. Raise `max_tokens` for that model. |
| `the DRI passphrase must be at least 12 characters` | Ask the person for a longer one. Do not suggest one. |
| The entity refuses to start after an upgrade | The code changed. The person runs `shi-agent --entity <name> amend --code --reason "upgrade"` with their passphrase. |
