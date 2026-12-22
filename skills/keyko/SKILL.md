---
name: keyko
description: Use keyko to work with a project's encrypted secrets (a secrets/ folder with config.toml and SOPS-encrypted .env files). Use it when a command needs secrets or environment variables, when adding, changing or removing a secret, when a secrets file has a git conflict, or when a build or check fails with a "keyko:" error.
---

# keyko for agents

Projects with `secrets/config.toml` keep their secrets in git, encrypted with SOPS + age. `keyko` opens them with the user's own age key (people listed under `[people]`), with level keys from a key server on the tailnet, or both. In agent mode (detected via `KEYKO_AGENT`, `AI_AGENT`, `CODING_AGENT`, `CLAUDECODE`, `CODEX_CI`, `GEMINI_CLI`, `OPENCODE`, `CURSOR_AGENT`, etc.), keyko only opens `dev`-level files by default unless `[agents]` in `secrets/config.toml` grants more levels or capabilities. So you can run with and change allowed files, and prepare everything else for a person.

Every keyko error ends with the command that fixes it. When that command is for the user ("ask the user to run it", "ask a maintainer to run"), give it to them verbatim instead of looking for another way.

Prefer `--json` where it applies (`doctor`, `whoami`, `people`, `check`, `recovery`, and the errors of `run`): stdout is one object, `{"ok":true,"data":...}` or `{"ok":false,"error":{"code","message","action"}}`. Decide on `error.code` (for example `AGENT_REFUSED`, `LEVEL_DENIED`, `NO_PERSONAL_KEY`, `TARGET_NOT_FOUND`) rather than on the message, and hand `error.action` to the user verbatim when the code says the step is theirs.

## Rules

- Never print, echo, log or paste a secret value. Do not run `env`, `printenv`, `set`, `cat` or `sops` on secrets. Do not read `.age/`, `~/.config/keyko/` or any key file.
- Only use secrets through `keyko run`: the values exist only in that process.
- When a value is needed that you do not have, ask the user to run the `set` command themselves. Do not ask them to paste it in chat.
- Never write a decrypted file to disk, and never edit `secrets/*.env` or `secrets/.sops.yaml` by hand (the second is generated). The only hand edit is resolving key lines in a merge conflict, see below.

## Find your way

```bash
keyko env                    # the environment the current branch deploys to
keyko names dev              # key names in secrets/dev.env (no key needed, nothing decrypted)
keyko names production/api   # works for any level: names are plaintext
keyko whoami                 # who the user is in [people], and what the key server gives them
keyko people                 # who opens which levels with their own key
keyko doctor                 # when something fails: what keyko sees here, and the command that fixes each problem
```

A target is `dev`, `<env>/<file>` (`production/api` means `secrets/production/api.env`), `auto` (the build file of the current branch's environment), or a path under `secrets/`. `secrets/config.toml` says which level each file belongs to (`[[files]]`, first match wins) and which environment each branch deploys to (`[[branches]]`).

## Run with secrets (dev level)

```bash
keyko run dev -- pnpm install
keyko run dev -- cargo test
keyko run dev -- sh -c 'some-tool --flag "$API_URL"'   # quote $VARS inside sh -c
```

Arguments pass through untouched. To test that a variable is set without printing it: `keyko run dev -- sh -c 'test -n "$NAME"'`.

## Change dev-level secrets

```bash
keyko set dev NAME --random 32               # a random secret; you never see it
printf %s "$NON_SECRET_VALUE" | keyko set dev NAME   # from stdin, for values that are not secret
keyko unset dev NAME
```

`set` creates the file and key if they are missing. Commit the changed `secrets/*.env` file: the diff shows the key name and nothing readable.

## Anything above allowed levels: prepare it and hand over

By default you cannot open or change existing files of `preview`, `production` or other levels above `dev` (unless `[agents].levels` in `secrets/config.toml` explicitly includes them). Asking for a disallowed level fails before any request, with `agents can only open ... files`. Do not look for a workaround. Instead:

1. Write the code, config and docs that use the new variable. Check names with `keyko names <target>`.
2. Give the user the exact commands to run, for example:

   ```bash
   keyko set production/api STRIPE_KEY            # prompts, hidden
   keyko set preview/web SESSION_SECRET --random 32
   keyko sync production/api --dry-run            # if the project pushes it to Dokploy
   ```

If you have keyko's MCP tools (`run`, `set_random`, `sync`...), use them for this instead: keyko asks the user in your interface, and once they accept, that level stays open for the session. Say first, in chat, why you need it, and keep the command short: they see it. If keyko answers `APPROVAL_REQUIRED`, call the tool it names (`allow_production`) and repeat. After `APPROVAL_DENIED`, do not retry until the user tells you to.

`edit`, `sync`, `keygen --level`, `install-hook`, `rotate-level`, `people add`/`invite`/`remove` and accepting invites are refused for agents by default unless explicitly enabled in `[agents].allow` of `secrets/config.toml`. Personal key commands (`keygen --upgrade`, `--lock`, `--unlock`, `--passphrase`) and unlocking passphrase-protected key files are always refused for agents; ask the user to run those commands. Recovery codes (`recovery setup`/`verify`/`rotate`/`remove`, `join` with a code) and `join --key-cmd` are always refused too: never ask the user for a recovery code.

## Getting dev access

If keyko says the user has no key, or is not in `[people]`:

1. Run `keyko join`. It creates the user's key if there is none (you never see it) and prints a `keyko people add ...` line.
2. Give the user that line: a maintainer of the project runs it, commits and pushes. Then `git pull` and check with `keyko whoami`.

Do not edit `[people]` in `config.toml` yourself: adding someone also re-encrypts files, which `people add` does.

## Checks and conflicts

```bash
keyko check                  # before committing anything under secrets/; needs no key
keyko audit                  # check OSV.dev advisories, releases, and local hygiene (or --offline)
```

It fails on a plaintext value, a stray file under `secrets/`, a stale `.sops.yaml`, a file not encrypted for its recipients, or an environment directory missing from `[[branches]]`. Fix the cause it names. If a fix needs `keyko rekey`, hand that to the user unless every file involved is `dev`.

On a git conflict in `secrets/<file>.env`, resolve the key lines like any conflict, keep either side's `sops_*` lines, then run `keyko merge-fix <target>`. For files above `dev` that last step is the user's.

## Errors

| Message | Meaning, and what to do |
| --- | --- |
| `agents can only open ... files ...; ask the user to run it: keyko ...` | Expected when the level is not allowed by `[agents].levels` (`dev` by default). Give the user that command. |
| `agents cannot ...; ask the user to run it: keyko ...` | Same: `edit`, `sync`, `keygen --level`, `install-hook`, `rotate-level`, `people add`/`invite`/`remove` and accepting invites require explicit `[agents].allow` opt-in; personal key commands (`keygen --upgrade`/`--lock`/`--unlock`/`--passphrase`) are always for people. |
| `the user did not allow ...` | They said no. Do not retry or look for another way: ask how to go on. |
| `agents need the user's permission for ...; ask the user to run it: keyko ...` | Your interface could not ask them. Give them that command. |
| `your key file ... is passphrase-protected; agents cannot unlock it` | The user locked their key file with `--lock`. Give them the exact command to run themselves. |
| `your key is provided by key_cmd; agents cannot invoke it by default ...` | The user stores their key in a password manager via `key_cmd`. Give them the command to run (or they can configure `agent_key_file` in `~/.config/keyko/config.toml`). |
| `level dev of <project> opens with personal keys, and you have none ...; run: keyko join` | See [Getting dev access](#getting-dev-access). |
| `your key is not in [people] ...; ask a maintainer to run: keyko people add ...` | Give the user that command. |
| `<name> does not have level dev ...; ask a maintainer to run: keyko people add <name> --levels dev` | Same. |
| `... is not encrypted for <name> yet; someone who can open level ... must run keyko rekey` | The config lists them but the file was not re-encrypted. `git pull` first; if it persists, ask the user. |
| `cannot reach the key server ... are you on the tailnet?` | The machine is not on Tailscale or the server is down. Ask the user; do not retry in a loop. |
| `the key server refused (403): ... may not have level dev` | The user lacks the grant. A tailnet admin must add them to the group. |
| `the key server refused (401)` | The request did not come through `tailscale serve`; the `server` URL in `config.toml` is probably wrong. |
| `secrets/x.env does not exist; keyko set x NAME creates it` | Wrong target, or the file is new: `set` creates it. `run --optional` runs without it. |
| `matches no [[files]] rule` | `config.toml` has no level for that path. Ask before adding a rule. |
| `could not decrypt ...; if git merged it, run: keyko merge-fix ...` | Key mismatch or a broken file after a merge. Run `merge-fix` for a `dev` file; otherwise tell the user. |
| `no secrets/config.toml ...; start one with: keyko init` | Not a keyko project (or the wrong directory). Ask the user before running `init`. |
