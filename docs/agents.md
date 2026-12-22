# Agents

keyko detects coding agents and limits what they can open. By default, an agent can use `dev` and nothing else. For the rest, it asks you.

- [Connect your agent](#connect-your-agent)
- [Import `.env` files](#import-env-files)
- [What agents may do](#what-agents-may-do)
- [Change what agents may do](#change-what-agents-may-do)
- [Give an agent its own key](#give-an-agent-its-own-key)
- [Teach your agent](#teach-your-agent)

## Connect your agent

Add keyko to your agent once, as an MCP server:

```bash
claude mcp add keyko -- keyko mcp       # Claude Code
codex mcp add keyko -- keyko mcp        # Codex
agy mcp add keyko keyko mcp             # Antigravity
```

In other apps, such as T3 Code, add an MCP server with the command `keyko` and the argument `mcp`.

When your agent needs `production`, you see a question like this inside the agent:

```text
Let the agent use production secrets of storefront in any command until it closes?
Runs: ./deploy.sh
File: secrets/production/api.env
```

- **Accept** opens that level of that project until the agent closes, or after an hour without use.
- **Only this command** allows just this one. Some agents do not show this option.
- **Decline** stops it.

Good to know:

- Levels that agents may already open never ask.
- `sync` has its own question, because it publishes.
- keyko uses your own key after you accept, so your password manager may ask too.
- Commands run on your machine, outside the agent's sandbox.
- The output hides secret values of 6 characters or more. A command can still send them elsewhere, so **read what you accept**.
- If your agent cannot show the question, keyko gives you the command to run yourself.
- keyko trusts the agent's answer. An agent set to never ask may accept or decline for you.

### Antigravity

Antigravity asks before every tool, and cannot show keyko's question. There, keyko adds one tool for each closed level, such as `allow_production`. Accepting that tool is the permission.

To be asked only about those, allow the others in `~/.gemini/antigravity-cli/settings.json`:

```json
{ "permissions": { "allow": ["mcp(keyko/status)", "mcp(keyko/names)", "mcp(keyko/scan_env_files)", "mcp(keyko/check_import)", "mcp(keyko/run)", "mcp(keyko/set_random)", "mcp(keyko/unset)", "mcp(keyko/sync)"] } }
```

Antigravity may use commands in the terminal instead of these tools. If you prefer the tools, tell it: "use keyko's MCP tools".

Do not allow `mcp(keyko/*)` or `mcp(keyko/import)`. For `allow_production` and `import`, that card is the only question you get. It does not show the plan of an import, so read what the agent says first, or press Ctrl+O to see it.

## Import `.env` files

Ask your agent to move the project's `.env` files to keyko. It reads your code to decide where each one goes, and works with names only: keyko moves the values and never shows them.

Before anything changes, you see where everything goes:

```text
Import 20 values into the secrets of storefront?
.env -> dev (12), apps/api/.env.production -> production/api (8)
Nothing is replaced. Left out: OLD_TOKEN in .env.
```

This question appears for every import, also for `dev`. A yes covers only that import, and if a file in `secrets/` changes while you decide, nothing is imported. Your `.env` files stay as they are, so you can delete them when everything works.

An agent can still open a `.env` file by itself, because it is plain text. The [skill](#teach-your-agent) tells it not to.

## What agents may do

| Action | By default |
| --- | --- |
| Use and change `dev` secrets | Yes |
| List the names in any file | Yes |
| Use other levels | Asks you |
| Save to Dokploy with `sync` | Asks you |
| Import `.env` files | Asks you, every time |
| Open a decrypted file with `edit` | No |
| Add or remove people, accept invites | No |
| Install git hooks | No |
| Use the break-glass key | No |
| Use recovery codes, or manage or unlock your personal key | Never |

"Asks you" needs `keyko mcp`. Without it, or in the terminal, keyko refuses and prints the command for you to run.

These limits are a guardrail, not a boundary. An agent that controls your shell can get around them, and one that can write in the project can edit `secrets/config.toml` or copy a file to another level. For a real boundary, [give it its own key](#give-an-agent-its-own-key).

### How keyko detects agents

It looks for the variables that agents set: `AI_AGENT`, `CODING_AGENT`, `CLAUDECODE`, `CODEX_CI`, `CODEX_SANDBOX`, `GEMINI_CLI`, `OPENCODE`, `CURSOR_AGENT`, `CLINE_ACTIVE`, `AIDER`, `AMP_CURRENT_THREAD_ID` and `ANTIGRAVITY_AGENT`. For any other agent, set `KEYKO_AGENT=1`.

## Change what agents may do

Add `[agents]` to `secrets/config.toml`:

```toml
[agents]
levels = ["dev", "preview"]     # levels they open without asking; ["*"] for all
allow = ["edit"]                # other things they may do
allow_break_glass = false       # whether they may use the break-glass key
```

| In `allow` | Lets agents |
| --- | --- |
| `edit` | Open decrypted files. |
| `people` | Invite, add and remove people. |
| `invite` | Accept an invite. |
| `dokploy` | Run `sync`. |
| `hooks` | Install the git hook. |

## Give an agent its own key

An agent with its own key can only open what that key opens, whatever it does.

Create the key and add it to the project as if it were a person:

```bash
KEYKO_KEY_FILE=~/.config/keyko/agent-key.txt keyko join agent    # prints the next command
keyko people add agent age1pq1... --levels dev                   # then commit and push
```

**On your machine**, tell keyko to use it for agents in `~/.config/keyko/config.toml`:

```toml
agent_key_file = "~/.config/keyko/agent-key.txt"
```

This also avoids password manager prompts when an agent uses `dev`. Your own key is still on this machine, so the limit is only as strong as your agent's access to it.

**Somewhere else**, such as a cloud sandbox, save the last line of the key file as `SOPS_AGE_KEY` in the agent's environment, then delete the file. Your own key is not there, so this is a real boundary.

## Teach your agent

[`skills/keyko/SKILL.md`](../skills/keyko/SKILL.md) is an [Agent Skill](https://agentskills.io) that explains to agents how to use keyko safely. Copy it into your project:

```bash
mkdir -p .agents/skills/keyko
curl -fsSL https://raw.githubusercontent.com/pokedotdev/keyko/main/skills/keyko/SKILL.md -o .agents/skills/keyko/SKILL.md
```

Some agents read their own folder instead, such as `.claude/skills/keyko/`.

Agents should also use [`--json`](commands.md#json-output), which gives them stable error codes and the exact command to give you.
