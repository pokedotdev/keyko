---
name: keyko
description: Use keyko to work with a project's encrypted secrets (a secrets/ folder with config.toml and SOPS-encrypted .env files). Use it when a command needs secrets or environment variables, when adding, changing or removing a secret, when moving .env files to keyko, when a secrets file has a git conflict, or when a build or check fails with a "keyko:" error.
---

# keyko for agents

A project with `secrets/config.toml` keeps its secrets in git, encrypted. `keyko` opens them with the user's key. As an agent, you can use the `dev` level by default, plus the levels in `[agents].levels` of `secrets/config.toml`. For any other level, the user decides.

## Rules

- **Never show a secret value.** Do not print, log or paste one. Do not run `env`, `printenv`, `set`, `cat` or `sops` to read secrets.
- **Never open a `.env` file** that may hold real values. `keyko import --scan` shows its names.
- **Never read key files**: `.age/`, `~/.config/keyko/` or any other.
- **Use secrets only through `keyko run`.** Never write a decrypted file to disk.
- **Do not ask for values or recovery codes in chat.** When you need a new value, give the user the `keyko set` command to run.
- **Do not edit `secrets/*.env` or `secrets/.sops.yaml` by hand.** The only exception is a git conflict (see below).
- **When keyko refuses, do not look for a way around it.** Its error ends with the command to run. If that command is for the user, give it to them exactly as it is.

## Use the MCP tools when you have them

Prefer the tools of the MCP server `keyko` to the commands below: they work outside your sandbox, and can ask the user for permission. They are `status`, `names`, `run`, `set_random`, `unset`, `sync`, `scan_env_files`, `check_import` and `import`.

If you have a general tool such as `call_mcp_tool`, you will not see them in your list of tools. Call `call_mcp_tool` with the server `keyko` and the tool `status` first. Use the commands only if that fails.

## Look around

```bash
keyko names dev              # names in secrets/dev.env; works for any level, never shows values
keyko whoami                 # who the user is, and their levels
keyko people                 # who can open what
keyko env                    # the environment of the current branch
keyko doctor                 # when something fails: what is wrong and how to fix it
```

A target names a file: `dev` is `secrets/dev.env`, `production/api` is `secrets/production/api.env`, and `auto` is the file for the current branch. In `secrets/config.toml`, `[[files]]` gives the level of each file.

Add `--json` to `doctor`, `whoami`, `people`, `check`, `recovery`, `import` and `run` to get `{"ok":true,"data":...}` or `{"ok":false,"error":{"code","message","action"}}`. Decide by `error.code`, not by the message. `error.action` is the command that fixes it.

## Run a command with secrets

```bash
keyko run dev -- pnpm install
keyko run dev -- sh -c 'some-tool --flag "$API_URL"'    # to use a variable in the command
keyko run dev -- sh -c 'test -n "$NAME"'                # to check that a variable is set
```

## Change secrets

```bash
keyko set dev NAME --random 32                        # a random secret that nobody sees
printf %s "http://localhost:3000" | keyko set dev NAME    # only for values that are not secret
keyko unset dev NAME
```

`set` creates the file if needed. Run `keyko check` before you commit changes in `secrets/`.

## Use other levels

**With keyko's MCP tools** (`run`, `set_random`, `unset`, `sync`), call them directly. keyko asks the user in your interface, and accepting opens that level for the session.

- First, say in chat why you need it. Keep the command short, because the user reads it.
- `APPROVAL_REQUIRED`: call the tool it names, such as `allow_production`, then repeat your call.
- `APPROVAL_DENIED`: stop, and ask the user how to continue. Do not retry.

**Without them**, prepare everything else, and give the user the exact commands:

```bash
keyko set production/api STRIPE_KEY               # asks for the value, hidden
keyko set preview/web SESSION_SECRET --random 32
keyko run production/api -- ./deploy.sh
```

## Move `.env` files to keyko

You plan it with names, and keyko moves the values.

- **With MCP** ([look for it first](#use-the-mcp-tools-when-you-have-them)): `scan_env_files`, `check_import` and `import`, which asks the user for you.
- **Without it:** `keyko import --scan --json`, and `keyko import --plan --dry-run --json` with the plan on stdin.

Never write the plan to a file.

1. **Scan.** You get the files, their names, and what stands out: empty, repeated, unclear or production-looking values, and files in git.
2. **Learn how the project uses them.** Read the code, `package.json` scripts, Docker files, CI and the framework's rules for `.env` files. `.env.example` is safe to open.
3. **Plan.** If there is no `secrets/config.toml`, the project needs `keyko init` first: ask before running it. Check that `[[files]]` gives each new file the right level.
4. **Check the plan** until it has no mistakes.
5. **Tell the user** in a few words what goes where, and import. keyko asks them. Without MCP, run the plan again without `--dry-run`: it refuses, and `error.action` is the command to give them, exactly as it is.
6. **Finish.** Change scripts and docs to `keyko run <target> -- ...`, test that the project starts, and run `keyko check`. Pass on what is in `next`. Leave deleting the `.env` files to the user, and commit only if they want you to.

A plan is a list, on stdin as TOML:

```bash
keyko import --plan --dry-run --json <<'PLAN'
[[import]]
from = ".env"
to = "dev"
skip = ["OLD_TOKEN"]

[[import]]
from = "apps/api/.env.production"
to = "production/api"
rename = { DB = "DATABASE_URL" }
PLAN
```

Other settings: `only`, `literal`, `expand` and `overwrite`. Every name with a value must be imported or skipped.

**Decide by yourself** whatever you can, and mention it in the summary. Good defaults:

| Case | Default |
| --- | --- |
| `.env`, `.env.local`, `.env.development` | `dev` |
| `.env.production` and similar | `production/<app>` |
| Several apps | One file for each app |
| The same name in `.env` and `.env.local` | Keep the one the framework uses, and skip the other |
| A variable that nothing seems to use | Import it |
| An unclear value | `expand` if the project's loader resolves `$NAME`; otherwise `literal` |
| A value that `secrets/` already has | Keep the one in `secrets/` |

**Ask only when a mistake would give access to more people or lose a value**, and the project does not settle it:

- A production-looking key is in a development file.
- Two files have different values for the same place.
- You cannot tell which environment a file is for.

Ask everything at once, with what you recommend.

## Talk to the user

This is a guide; you decide how to write each message. Short and plain works best: the result first, then one next step. Leave out how keyko works inside, and lists that nobody needs to read.

> I'll move 20 secrets to keyko: 12 to `dev` and 8 to `production/api`. I leave out `OLD_TOKEN`, because nothing uses it. Accept the question to continue.

> One question: `STRIPE_KEY` in `.env` looks like a production key. I recommend moving it to `production/api`, so not everyone with `dev` can use it. Shall I?

> Done: 20 secrets are in keyko, and the app starts. `.env.production` was in git, so change those 8 values when you can.

## What is for the user

Some things are for the user unless `[agents].allow` includes them: `edit`, `sync`, `install-hook`, accepting an invite, and `people add`, `invite` or `remove`. Recovery codes, passphrases and `keygen --upgrade`, `--lock` or `--unlock` are always for the user.

## When the user has no access

1. Run `keyko join`. It creates their key if there is none, and prints a `keyko people add ...` command.
2. Ask the user to send that command to a teammate, who runs it, commits and pushes.
3. Run `git pull`, then `keyko whoami`.

Do not add people to `config.toml` by hand: `people add` also re-encrypts the files.

## Fix a git conflict

1. In `secrets/<file>.env`, resolve the lines of each name as usual. Keep the `sops_*` lines of either side.
2. Run `keyko merge-fix <target>`. For levels you cannot open, ask the user to run it.

## Common errors

| Message | What to do |
| --- | --- |
| `agents can only open ...` or `agents cannot ...` | Give the user the command in the message. |
| `the user did not allow ...` | Do not retry. Ask how to continue. |
| `... changed in the meantime, so nothing was imported` | Check the plan again, tell the user what is different, and import again. |
| `your key file ... is passphrase-protected` | Give the user the command to run. |
| `your key is provided by key_cmd; agents cannot invoke it ...` | Give the user the command, or suggest `agent_key_file` in `~/.config/keyko/config.toml`. |
| `... you have none at ...; run: keyko join` | See [When the user has no access](#when-the-user-has-no-access). |
| `your key is not in [people] ...` or `... does not have level ...` | Ask the user to send the command to a teammate. |
| `... is not encrypted for ... yet` | Run `git pull`. If it continues, ask the user: someone must run `keyko rekey`. |
| `could not decrypt ...` | If git just merged the file, run `keyko merge-fix`. Otherwise, tell the user. |
| `... does not exist; keyko set ... creates it` | Check the target. If the file is new, `set` creates it. |
| `matches no [[files]] rule` | The file has no level. Ask the user before adding a rule. |
| `no secrets/config.toml ...` | This is not a keyko project, or you are in the wrong folder. Ask before running `keyko init`. |
| A stale `.sops.yaml`, or a file not encrypted for its recipients | Run `keyko rekey` if every file is in a level you can open. Otherwise, ask the user. |
