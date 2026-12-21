# Agents

## Detection

keyko enables agent mode whenever any standard coding-agent environment variable is set (to any non-empty value other than `0` or `false`):

- Generic standards: `KEYKO_AGENT`, `AI_AGENT`, `CODING_AGENT`
- Specific tools: `CLAUDECODE`, `CODEX_CI`, `CODEX_SANDBOX`, `GEMINI_CLI`, `OPENCODE`, `CURSOR_AGENT`, `CLINE_ACTIVE`, `AIDER`, `AMP_CURRENT_THREAD_ID`, `ANTIGRAVITY_AGENT`

## What an agent may do (by default)

Without an `[agents]` block in `secrets/config.toml`, an agent only opens `dev`-level files:

- it only ever asks the key server for `dev`;
- it uses your own key for `dev` files only;
- it never uses the break-glass key;
- it refuses `edit`, `sync` (Dokploy), `install-hook`, `keygen --level`, `rotate-level`, `people add`/`invite`/`remove`, and accepting invites;
- it never unlocks passphrase-protected key files or runs personal key management (`keygen --upgrade`/`--lock`/`--unlock`/`--passphrase`);
- it never touches recovery codes (`recovery setup`/`verify`/`rotate`/`remove`, or `join` with a recovery code) and never chooses where your key comes from (`join --key-cmd`), whatever `[agents]` allows: a recovery code opens every level you have in every project, so it must never pass through an agent's transcript.

Anything else fails before a key is used, with the exact command for you to run, for example `ask the user to run it: keyko run production/api -- ./deploy.sh`.

This is a guardrail, not a boundary: an agent with your shell could run the binary without the variable.

## Configuring agent permissions (`[agents]`)

Projects can relax specific guardrails in `secrets/config.toml` under `[agents]`:

```toml
[agents]
# Levels an agent may open (default: ["dev"]). Use ["*"] for all levels.
levels = ["dev", "staging"]

# Extra capabilities enabled for agents (default: [])
# Supported values: "edit", "people", "rotate", "keygen", "dokploy", "hooks", "invite"
allow = ["edit", "dokploy"]

# Allow agents to use the break-glass key file .age/key.txt (default: false)
allow_break_glass = false
```

Personal key management (`keygen --upgrade`, `--lock`, `--unlock`, `--passphrase`) and unlocking passphrase-protected keys always remain blocked in agent mode.

## How an agent gets access

- **On your machine** it uses what you use: your key, or your tailnet login. Nothing to set up. If you have neither, the agent can run `keyko join` and hand you the command it prints.
- **With 1Password / `key_cmd` (zero human prompts):** keep your personal key in 1Password via `key_cmd` in `~/.config/keyko/config.toml` and give agents a dedicated `dev`-only key file via `agent_key_file`:

  ```bash
  KEYKO_KEY_FILE=~/.config/keyko/agent-key.txt keyko join agent   # prints: keyko people add agent age1pq1... --levels dev
  keyko people add agent age1pq1... --levels dev                  # then commit and push
  ```

  ```toml
  # ~/.config/keyko/config.toml (chmod 600)
  key_cmd = ["op", "read", "op://Private/keyko/private-key"]
  agent_key_file = "~/.config/keyko/agent-key.txt"
  ```

  Agents open `dev` with zero biometric prompts and are cryptographically unable to decrypt higher levels, while your personal key stays in 1Password. (`key_cmd` is blocked in agent mode by default unless `allow_agent_key_cmd = true` is set.)
- **Without your key** (a cloud sandbox, a shared runner), give it a key of its own that only opens the levels it should access (e.g. `dev`). That key opens nothing else, so this one is a cryptographic boundary:

  ```bash
  KEYKO_KEY_FILE=agent-key.txt keyko join agent   # prints: keyko people add agent age1pq1... --levels dev
  keyko people add agent age1pq1... --levels dev  # then commit and push
  ```

  Set the last line of `agent-key.txt` as `SOPS_AGE_KEY` in the agent's environment, and delete the file.

## Structured output

Agents should pass `--json` (see [JSON output](commands.md#json-output---json)): `whoami --json` says who they are and what they may open, and a failing `run --json` returns a stable `error.code` (`AGENT_REFUSED`, `LEVEL_DENIED`, `NO_PERSONAL_KEY`, ...) with an `action`, the exact command to hand to the user, instead of text to interpret. When something does not work, `doctor --json` lists what keyko sees (key, levels, agent mode) and the command that fixes each problem.

## The agent skill

[`skills/keyko/SKILL.md`](../skills/keyko/SKILL.md) follows the standard Agent Skills format and teaches this workflow: run with allowed secrets, set random values, check before committing, and hand restricted operations to a person as ready-to-run commands. Copy it into your project's standard skills folder (or your agent's folder, such as `.claude/skills/keyko/`):

```bash
mkdir -p .agents/skills/keyko && cp path/to/keyko/skills/keyko/SKILL.md .agents/skills/keyko/
```
