# Proposal: agent approvals

Status: shipped in 0.6.1 (#12). The first design used a window of the desktop; it changed before
release (see [Alternatives considered](#alternatives-considered)).

## Goal

When a coding agent needs something it may not open, ask the person **inside the agent's own
interface** instead of handing them a command to copy. It must work in Claude Code, Codex and
Antigravity, need no background service, and change nothing for anyone who does not connect it.

This stays a guardrail, not a boundary (see [Limits](#limits)).

## User experience

Add keyko to your agent once. There is nothing else to turn on:

```bash
claude mcp add keyko -- keyko mcp
codex mcp add keyko -- keyko mcp
agy mcp add keyko keyko mcp
```

The levels in `[agents].levels` never ask. When the agent asks for any other, its interface shows:

```text
Let the agent use production secrets of storefront in any command until it closes?
Runs: ./deploy.sh
File: secrets/production/api.env

[ ] Only this command
Accept   Decline
```

## Who decides

| Request | Decided by |
| --- | --- |
| `status`, `names` | Nobody: no secret is opened |
| `run`, `set`, `unset` on a level in `[agents].levels` | The agent's own mode (its rules, its reviewer, or its prompt) |
| `run`, `set`, `unset` on any other level | The person, in the agent's interface |
| `sync`, without `dokploy` in `[agents].allow`, or on any other level | The person, in the agent's interface |
| Recovery codes, personal key management, `join --key-cmd`, `edit`, the break-glass key | Never approvable |

- **From the terminal, in agent mode,** what would ask is refused with the command for the user, as
  before. A process per command has nobody to ask and no session to remember.
- `people`, `rotate-level`, `keygen --level` and hooks keep depending on `[agents].allow`.
- keyko checks first what a click cannot fix: a missing file, or a level the person does not have.
  Those fail with their usual errors and no question.

### Two layers, without asking twice

Agents already judge whether a command is safe: Claude Code's auto mode, Codex's auto-review, or a
prompt. keyko does not repeat that. It only guards the levels nobody gave to agents, because it cannot
know whether a call was reviewed or the agent runs without restrictions.

An MCP server runs outside the agent's sandbox: in the prototype, with the Codex and Antigravity
sandboxes on, it had network access and could write to the home directory. So the `run` tool is
annotated as destructive and open-world, which is what makes agents review it, and the docs do not
suggest allowing it permanently where the agent has a reviewer.

### Antigravity

Antigravity says it supports MCP questions, but cancels them without showing them. It does ask before
each MCP tool, so there keyko offers a tool for each closed level: `allow_production`, and
`allow_production_sync` in projects with Dokploy. `run` answers `APPROVAL_REQUIRED` and names the tool;
the agent calls it, and Antigravity's own card is the question. Other agents do not get these tools,
because they might run them without asking.

The user can allow the other tools once, in `~/.gemini/antigravity-cli/settings.json`, and be asked only
for levels.

## The session

- A grant covers one level of one project: `run`, `set` and `unset` with all its files. Allowing
  `production` does not allow `staging`.
- `sync` is granted apart, also per level, because it publishes.
- It lives only in the memory of the `keyko mcp` process. No file is written, so there is none to
  forge or clean up.
- It ends when the agent closes the server, or after 1 hour without use. The hour uses wall-clock
  time, so it also passes while a laptop sleeps.
- There is no "always allow". That is `[agents].levels`, which is written in the project and
  reviewed in git.

## The MCP server

`keyko mcp` speaks MCP over stdio. Everything that arrives through it is an agent, whatever the
environment says: Codex and Antigravity do not pass the variables that identify them to MCP servers.
Commands it starts get `KEYKO_AGENT=1`, so a nested `keyko` is in agent mode too.

| Tool | Input | Result |
| --- | --- | --- |
| `status` | | What `doctor --json` reports, and the levels the user allowed |
| `names` | `target` | Key names, never values |
| `run` | `target`, `command` (list of arguments) | Exit code and output |
| `set_random` | `target`, `name`, `bytes` | Done; the value is never returned |
| `unset` | `target`, `name` | Done |
| `sync` | `target`, `dry_run`, `deploy` | Changed key names |

Version 0.6.2 added `scan_env_files`, `check_import` and `import`. `import` asks every time, and its yes
is never remembered (see [Agents](../agents.md#import-env-files)).

- Every tool takes an optional `directory`, for apps that start servers outside the project.
- `run` replaces secret values of 6 characters or more in the output with their name, and truncates
  long output. This helps against accidents: an agent can encode a value before printing it.
- Errors carry the same `code`, `message` and `action` as `--json`.
- Long-running commands, such as a development server, belong in the CLI.

## The question

- It is an MCP elicitation. Nothing in its form is required, so accepting takes one step, also in
  apps that only show Approve and Decline.
- It has three lines, with the action in the second: Claude Code shows three and folds the rest.
- Text from the agent has control, bidirectional and invisible characters escaped. A command too long
  to show in full says how many characters are hidden.
- `set` shows the variable's name, never a value.
- keyko asks one question at a time, and withdraws it if the agent cancels the request.
- A refusal faster than any person (200 ms) means the agent did not show it. The agent then gets the
  command for the user.

## Which key opens an approved file

The person's own key, as if they ran the command: not `agent_key_file`, which usually opens only
`dev`. `key_cmd` runs, so a password manager may add its own prompt. A key file with a passphrase is
still refused, because there is no terminal to type it in. No private key is kept between requests.

## Errors

New codes: `APPROVAL_DENIED`, which tells the agent not to retry, and `APPROVAL_REQUIRED`, for
Antigravity. When the agent cannot ask, the code stays `AGENT_REFUSED`, with the command for the user.

## Compatibility

Nothing changes in `secrets/config.toml` or in the user's config, so neither teammates on older versions
nor a downgrade are affected.

## Limits

- An agent with your shell can still unset the variables that identify it, edit the config, or copy a
  file to another level. For a boundary, give the agent a key of its own that only opens `dev`.
- "Allow for this session" trusts the agent with any command on that level, and a command can print
  or send the values it gets. The same is true of the levels in `[agents].levels`, with no question.
- keyko trusts the agent's answer. One set to never ask may refuse or accept for the user: Codex in
  full access is reported to refuse
  ([codex#19554](https://github.com/openai/codex/issues/19554)), and T3 Code's source accepts for
  Codex in full access.
- An app that shares one server process between conversations shares its grants too.

## Alternatives considered

- **A window of the desktop** (`zenity`, `kdialog`, `osascript`). It worked in the three agents, and was
  the first implementation. Dropped because it interrupts the desktop for something that belongs in the
  agent, needs more tools, and appears on the wrong computer when the agent is used through the web.
- **Only each agent's permission rules.** Three formats, and they do not know about levels.
- **Allow for 15 minutes.** Interrupts long tasks, stays open after short ones, and would need a file
  to work across processes.
- **A bypass of our own** (`keyko mcp --bypass LEVELS`, per agent). The agent's own rule and
  `[agents].levels` cover almost the same with nothing new to explain, and a bypass makes it easy to
  leave `production` open by accident. What it would add is a permission for one person or one agent;
  it can come later without breaking anything.
- **Asking on every `run` through MCP.** Repeats the agent's own review.
- **A background service.** Something else to install and keep running, for no gain here.

## What was tested

By hand on Linux, with the real binary in the agents' interactive interfaces:

- **Claude Code 2.1.355**, without permission checks: one question, accepted, covered two commands; a
  refusal stopped it, and the agent did not retry.
- **Antigravity 1.6.2**: the agent said why it needed the level and called `allow_production`; once
  accepted in its card, the command ran.
- **T3 Code** on the web, with Claude Code in full access: keyko's question appeared as an approval
  card and waited 15 minutes for its answer. Approving it covered the next command too, declining
  stopped the agent, and another thread had its own server process and asked again.

An earlier prototype showed that two sessions at once of each agent had separate server processes, which
ended with the session.

## Still to test

- Codex, which could not be tested: the account had no credits.
- macOS.
- Whether the Antigravity app and its shared server mix conversations in one process.
