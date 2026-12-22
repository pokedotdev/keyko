# Proposal: agent approvals

Status: draft, for 0.6.1. A prototype proved the main path; nothing is implemented yet.

## Goal

When a coding agent needs something it may not open, ask the person in a window instead of handing
them a command to copy. It must work the same in Claude Code, Codex and Antigravity, need no
background service, and change nothing for anyone who does not turn it on.

This stays a guardrail, not a boundary (see [Limits](#limits)).

## User experience

Turn it on once, in your own `~/.config/keyko/config.toml`:

```toml
agent_approvals = true
```

Add keyko to your agent once:

```bash
claude mcp add keyko -- keyko mcp
codex mcp add keyko -- keyko mcp
agy mcp add keyko keyko mcp
```

The levels in `[agents].levels` never open a window. When the agent asks for any other:

```text
An agent asks for access

Project:  storefront
Level:    production
File:     production/api
Command:  ./deploy.sh

"Allow for this session" covers any command, set and unset
with every production file, until the agent closes.

[Deny]   [Allow once]   [Allow for this session]
```

No answer in 60 seconds, or closing the window, means no.

## Who decides

| Request | Decided by |
| --- | --- |
| `status`, `names` | Nobody: no secret is opened |
| `run`, `set`, `unset` on a level in `[agents].levels` | The agent's own mode (its rules, its reviewer, or its prompt) |
| `run`, `set`, `unset` on any other level | The person, in the window |
| `sync`, without `dokploy` in `[agents].allow`, or on any other level | The person, in the window |
| Recovery codes, personal key management, `join --key-cmd`, `edit`, the break-glass key | Never approvable |

- The same rules apply through MCP and through the CLI in agent mode.
- **Off, or no desktop** (SSH, CI, a sandbox): what would open a window is refused with the command
  for the user, as today.
- `people`, `rotate-level`, `keygen --level` and hooks keep depending on `[agents].allow`.
- keyko checks first what a click cannot fix: a missing file, or a level the person does not have.
  Those fail with today's errors and no window.

### Two layers, without asking twice

Agents already judge whether a command is safe: Claude Code's auto mode, Codex's auto-review, or a
prompt. keyko does not repeat that. It only guards the levels nobody gave to agents, because it cannot
know whether a call was reviewed or the agent runs without restrictions.

An MCP server runs outside the agent's sandbox: in the prototype, with the Codex and Antigravity
sandboxes on, it had network access and could write to the home directory. So the `run` tool is
annotated as destructive and open-world, which is what makes agents review it, and the docs do not
suggest allowing it permanently where the agent has a reviewer.

Antigravity asks for every MCP tool by default and documents no reviewer. There, the standard answer is
its own rule, once, in `~/.gemini/antigravity-cli/settings.json`; the window still guards the other
levels:

```json
{ "permissions": { "allow": ["mcp(keyko/*)"] } }
```

## The session

- A grant covers one level of one project: `run`, `set` and `unset` with all its files. Allowing
  `production` does not allow `staging`.
- `sync` is granted apart, also per level, because it publishes.
- It lives only in the memory of the `keyko mcp` process. No file is written, so there is none to
  forge or clean up.
- It ends when the agent closes the server, or after 1 hour without use. The hour uses wall-clock
  time, so it also passes while a laptop sleeps.
- The CLI has no session: each command is a new process, hence only "Allow once".
- There is no "always allow". That is `[agents].levels`, which is written in the project and
  reviewed in git.

## The MCP server

`keyko mcp` speaks MCP over stdio. Everything that arrives through it is an agent, whatever the
environment says: Codex and Antigravity do not pass the variables that identify them to MCP servers.
Commands it starts get `KEYKO_AGENT=1`, so a nested `keyko` is in agent mode too.

| Tool | Input | Result |
| --- | --- | --- |
| `status` | | What `doctor --json` reports |
| `names` | `target` | Key names, never values |
| `run` | `target`, `command` (list of arguments) | Exit code and output |
| `set_random` | `target`, `name`, `bytes` | Done; the value is never returned |
| `unset` | `target`, `name` | Done |
| `sync` | `target`, `dry_run`, `deploy` | Changed key names |

- Every tool takes an optional `directory`, for apps that start servers outside the project.
- `run` replaces secret values of 6 characters or more in the output with their name, and truncates
  long output. This helps against accidents: an agent can encode a value before printing it.
- Errors carry the same `code`, `message` and `action` as `--json`.
- Long-running commands, such as a development server, belong in the CLI.

## The window

- macOS: `osascript`. Linux: `zenity`, or else `kdialog`. No new dependencies.
- Deny has the focus, so a key pressed while typing elsewhere does not approve.
- Text from the agent is shown as plain text, with control and bidirectional characters escaped.
  A command too long to show in full says how many characters are hidden.
- `set` shows the variable's name, never a value.
- Codex does not pass `DISPLAY` or `WAYLAND_DISPLAY` to MCP servers. When they are missing, keyko
  looks for the Wayland socket in the user's runtime directory.
- keyko enforces the 60 seconds and closes the window if the agent cancels the request. It shows
  one window at a time.

## Which key opens an approved file

The person's own key, as if they ran the command: not `agent_key_file`, which usually opens only
`dev`. `key_cmd` runs, so a password manager may add its own prompt. A key file with a passphrase is
still refused, because there is no terminal to type it in. No private key is kept between requests.

## Errors

New codes: `APPROVAL_DENIED` and `APPROVAL_TIMEOUT`, both telling the agent not to retry. Without a
desktop the code stays `AGENT_REFUSED`, and the message says why there was no window.

## Compatibility

- Off by default, and nothing changes in `secrets/config.toml`: teammates on older versions are not
  affected.
- On your machine, keyko 0.6.0 and older reject a user config with `agent_approvals`. Remove the line
  before downgrading.

## Limits

- An agent with your shell can still unset the variables that identify it, or edit the config. For a
  boundary, give the agent a key of its own that only opens `dev`.
- "Allow for this session" trusts the agent with any command on that level, and a command can print
  or send the values it gets. The same is true of the levels in `[agents].levels`, with no window.
- The window appears on the machine that runs the agent. From a phone, nobody sees it and it is
  refused.
- An app that shares one server process between conversations shares its grants too.

## Alternatives considered

- **Questions through MCP (elicitation).** Codex in full access declines them without showing them
  ([codex#19554](https://github.com/openai/codex/issues/19554)), and Antigravity does not forward
  them to other apps
  ([antigravity-cli#2250](https://github.com/google-antigravity/antigravity-cli/issues/2250)).
- **Each agent's permission rules.** Three formats, and keyko cannot know whether anyone was asked.
- **Allow for 15 minutes.** Interrupts long tasks, stays open after short ones, and would need a file
  to work across processes.
- **A bypass of our own** (`keyko mcp --bypass LEVELS`, per agent). The agent's own rule and
  `[agents].levels` cover almost the same with nothing new to explain, and a bypass makes it easy to
  leave `production` open by accident. What it would add is a permission for one person or one agent;
  it can come later without breaking anything.
- **Asking on every `run` through MCP.** Repeats the agent's own review.
- **A background service.** Something else to install and keep running, for no gain here.

## What the prototype showed

Linux (niri, `zenity` 4.2.2), with each agent's command line in non-interactive mode:

| | MCP | Terminal | Terminal, sandboxed |
| --- | --- | --- | --- |
| Claude Code 2.1.355 | Window | Window | Not tested |
| Codex 0.179.0 | Window, also with its sandbox on | Window | No window, no network |
| Antigravity 1.6.2 | Window, also with its sandbox on | Window | No window, no network |

- Claude Code and Codex waited 75 seconds for an answer, and Antigravity 50.
- Two sessions at once of each agent had separate server processes, which stayed the same between
  calls and ended with the session.
- Closing the window counted as a denial.
- Claude Code's auto mode let MCP calls through without asking. Codex's auto-review is documented to
  cover MCP tools that need approval, but was not tested.
- In Antigravity, a rule for the server let its tools run without a prompt, and a rule for another
  server did not.

## Plan

1. **Approvals:** `agent_approvals`, the window, the CLI path, errors, `doctor` and docs.
2. **`keyko mcp`:** the tools, session grants, output redaction, setup docs and the skill.
3. **Before release**, by hand:
   - a person clicking each button (the prototype's windows all timed out or were closed);
   - the full 60 seconds in Antigravity;
   - the agents' interactive interfaces;
   - whether T3 Code, the Antigravity app and its shared server mix conversations in one process;
   - macOS.

Automated tests replace the window with a fake one through a test-only hook that release builds do
not contain.
