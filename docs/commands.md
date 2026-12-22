# Commands

Run `keyko <command> --help` for every option. A `<target>` names a file in `secrets/`, such as `dev` or `production/api` (see [Targets](configuration.md#targets)).

## Secrets

| Command | What it does |
| --- | --- |
| `run <target> -- <command>` | Runs a command with the file's values in its environment. With `--optional`, runs it even if the file does not exist. |
| `set <target> NAME` | Sets a value. It asks for it, hidden, or reads it from stdin. Creates the file if needed. |
| `set <target> NAME --random 32` | Sets 32 random bytes, in hexadecimal. |
| `unset <target> NAME` | Removes a value. |
| `import <file> --to <target>` | Moves the values of a `.env` file into `secrets/`. |
| `names <target>` | Lists the names in a file. Needs no key. |
| `edit <target>` | Opens the decrypted file in your `$EDITOR`. `sops` keeps a temporary copy while you edit. |
| `env [branch]` | Shows the environment of a branch. |
| `pair list\|add\|remove <target> LIST ...` | Manages a value that holds several `name=key` pairs, so you can rotate one at a time. |

### `import`

Copies values from `.env` files into `secrets/`, encrypted. It shows names, never values. See [Migrating](migrating.md#from-env-files) for examples.

- `import --scan` lists the `.env` files of the project and the names in each. It also points out empty values, repeated values, keys that look like production ones, and files committed to git.
- `import <file> --to <target>` imports one file. Use `-` as the file to read from stdin.
- `import --plan` reads a [plan](migrating.md#many-files-at-once) from stdin, to import several files at once.
- `--dry-run` shows what would change. `--yes` does not ask before importing.

- `--skip` leaves names out. `--literal` and `--expand` say how to read [values that are not clear](migrating.md#values-that-are-not-clear).

It imports everything or nothing, checks that the values open again, and never changes or deletes your `.env` files. If `secrets/` already has another value for a name, it keeps that one, unless you list the name in `--overwrite`. If a file in `secrets/` changes while you decide, it imports nothing.

Coding agents can scan and do dry runs. To import, [they ask you](agents.md#import-env-files) first.

## People and keys

| Command | What it does |
| --- | --- |
| `init` | Starts a project, with you in it. Creates your key if you have none. |
| `join` | Gets you into a project, or your key onto a new machine. |
| `whoami` | Shows who you are and your levels. |
| `people` | Lists people and their levels. |
| `people invite NAME` | Adds someone and prints a one-time code for them. |
| `people add NAME [KEY]` | Adds someone by public key, gives them more levels, or replaces their key. |
| `people remove NAME` | Removes someone, or only the levels in `--levels`. Lists the values to rotate. |
| `recovery setup` | Creates a recovery code for your key. Also `verify`, `rotate` and `remove`. |
| `keygen --lock` | Protects your key file with a passphrase. `--unlock` removes it. |
| `keygen --upgrade` | Replaces your old key with a post-quantum one. |
| `keygen --out FILE` | Creates a key for [a machine](machines.md). Without `--out`, creates a break-glass key in `.age/key.txt`. |

These commands re-encrypt the files they affect. `people invite`, `join` with an invite code, and `recovery` also commit and push `secrets/`; add `--no-push` to only commit. See [People](people.md).

## Checks and maintenance

| Command | What it does |
| --- | --- |
| `doctor` | Shows what keyko sees on your machine, and how to fix each problem. |
| `check` | Checks that every file is encrypted for the right people. Needs no key and no network. |
| `audit` | Looks for known vulnerabilities, new versions and weak settings. |
| `install-hook` | Runs `keyko check` before each commit that changes `secrets/`. |
| `recipients [target]` | Shows who can open each file. |
| `rekey` | Re-encrypts every file after you edit `config.toml` by hand. |
| `rekey --rotate` | The same, with a new encryption key for every file. |
| `revoke <public-key>` | Finishes removing a key that you took out of `config.toml`. Lists the values to rotate. |
| `merge-fix <target>` | Repairs a file after you resolve a git conflict in it. |

### `doctor`

Start here when something does not work. It checks your tools, project, key, levels, agent mode and recovery file. It changes nothing, never decrypts, works without a network and always exits with `0`.

### `check`

- `--strict` also fails on old keys that are not post-quantum.
- `--remote` also compares names with [Dokploy](configuration.md#dokploy).

### `audit`

It asks [OSV.dev](https://osv.dev) and GitHub Releases about keyko, `sops` and `age`. It sends only public package names and versions, and remembers the answers for an hour.

It fails when keyko has a known vulnerability, when your project or settings have errors, or when it cannot reach OSV.dev. New versions and vulnerabilities in `sops` or `age` are only warnings.

- `--strict` fails on warnings too.
- `--offline` checks only your machine and project.
- `--no-cache` asks again.

## Integrations

| Command | What it does |
| --- | --- |
| `mcp` | Lets coding agents use keyko and ask you for permission. Your agent starts it: see [Agents](agents.md). |
| `sync <target>` | Saves a file as the environment of its [Dokploy](configuration.md#dokploy) application. Shows names, never values. Also `--dry-run`, `--yes` and `--deploy`. |

## JSON output

Add `--json` to get one JSON object on stdout, for scripts and agents. It works with `check` (without `--remote`), `doctor`, `whoami`, `people`, `recovery`, `import` and `audit`, and with the errors of `run`.

```json
{ "version": 1, "ok": true, "data": { "person": "alice", "levels": ["dev"] } }
```

```json
{
  "version": 1,
  "ok": false,
  "error": {
    "code": "LEVEL_DENIED",
    "message": "alice does not have level production of storefront; ask a maintainer to run: keyko people add alice --levels production",
    "action": "keyko people add alice --levels production"
  }
}
```

- `action`, when present, is the command that fixes the error.
- `check` also returns `data.findings` when it fails.
- `doctor` returns `data.sections` and `data.summary`.
- `audit` has its own format.
- The exit code is `1` for errors and `2` for wrong arguments.
- `version` only changes if the format breaks. Codes are never renamed.

### Error codes

| Code | Meaning |
| --- | --- |
| `USAGE` | Wrong arguments. |
| `JSON_UNSUPPORTED` | This command has no `--json`. |
| `NO_PROJECT` | There is no `secrets/config.toml` here or in a parent folder. |
| `CONFIG_INVALID` | `secrets/config.toml` has a mistake. |
| `NO_PERSONAL_KEY` | You have no key on this machine. |
| `NOT_IN_PEOPLE` | Your key is not in the project. |
| `LEVEL_DENIED` | You don't have that level. |
| `AGENT_REFUSED` | Coding agents may not do this. The user can run `action`. |
| `APPROVAL_DENIED` | The user said no to the agent. Do not retry. |
| `APPROVAL_REQUIRED` | The agent must first call the `allow_...` tool that the message names. |
| `PASSPHRASE_REQUIRED` | The key file is locked, and keyko cannot ask for the passphrase. |
| `TARGET_NOT_FOUND` | The file does not exist. |
| `INVALID_TARGET` | The target is not a `.env` file that keyko can use. |
| `DECRYPT_FAILED` | Your key could not open the file. |
| `SOURCE_INVALID` | `import` cannot read that `.env` file. The message gives the line. |
| `PLAN_INVALID` | The plan of `import` has mistakes. The message lists them all. |
| `TARGET_CHANGED` | A file in `secrets/` changed while `import` was waiting for your answer. Import again. |
| `VALUE_UNCLEAR` | Programs may read some values in different ways, so `import` needs to know [how to read them](migrating.md#values-that-are-not-clear). |
| `EXEC_FAILED` | `run` could not start the command. |
| `CHECK_FAILED` | `check` found errors. |
| `SECRETS_DIRTY` | `secrets/` has changes that are not committed. |
| `RECOVERY_CODE_INVALID` | That is not a recovery code, or it has a typo. |
| `RECOVERY_NO_MATCH` | The recovery code opens no file in this project. |
| `RECOVERY_STALE` | The recovery file holds an old key. |
| `ERROR` | Any other error. |
