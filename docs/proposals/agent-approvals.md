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

Add keyko to your agent once, and let the agent use its tools without asking (keyko does the asking):

```bash
claude mcp add keyko -- keyko mcp
codex mcp add keyko -- keyko mcp
agy mcp add keyko keyko mcp
```

When the agent asks for something that needs you:

```text
An agent asks for access

Project:  storefront
File:     production/api
Command:  ./deploy.sh

"Allow for this session" covers any command with this file,
outside the agent's sandbox, until the agent closes.

[Deny]   [Allow once]   [Allow for this session]
```

No answer in 60 seconds, or closing the window, means no.

## What needs approval

| Request | Through MCP | Through the CLI, in agent mode |
| --- | --- | --- |
| `status`, `names` | Never asks | Never asks (as today) |
| `run`, level in `[agents].levels` | **Asks** (see below) | Runs (as today) |
| `run`, any other level | Asks | Asks, only "Allow once" |
| `set`, `unset`, level in `[agents].levels` | Done | Done (as today) |
| `set`, `unset`, any other level | Asks | Asks, only "Allow once" |
| `sync`, without `dokploy` in `[agents].allow` | Asks | Asks, only "Allow once" |

- **Off, or no desktop** (SSH, CI, a sandbox): what would ask is refused with the command for the
  user, as today.
- **Never approvable:** recovery codes, personal key management, `join --key-cmd`, `edit` and the
  break-glass key. `people`, `rotate-level`, `keygen --level` and hooks keep depending on
  `[agents].allow`.
- keyko checks first what a click cannot fix: a missing file, or a level the person does not have.
  Those fail with today's errors and no window.

### Why `run` through MCP always asks

An MCP server runs outside the agent's sandbox. In the prototype, with the Codex and Antigravity
sandboxes on, it had network access and could write to the home directory. A `run` tool that did not
ask would let a sandboxed agent execute anything on the machine, even with `dev` secrets. One
"Allow for this session" covers a normal working session, and `keyko run dev` from the agent's
terminal keeps working inside its sandbox without asking.

The other tools take no command, so they follow the level rule.

## The session

- A grant covers one project, one file, its level and one operation. Allowing `run` on
  `production/api` allows neither `set` on it nor `run` on `production/web`.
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
- "Allow for this session" trusts the agent with any command on that file, and a command can print
  or send the values it gets.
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
