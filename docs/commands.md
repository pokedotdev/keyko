# Commands

A `<target>` names a `.env` file under `secrets/`: `dev`, `production/api`, `auto` or a path (see [targets](configuration.md#targets)).

## Secrets

| Command | What it does |
| --- | --- |
| `run <target> [--optional] -- <cmd...>` | Runs `cmd` with the file's values in its environment; they exist nowhere else. With `--optional`, a missing file runs `cmd` without it. |
| `set <target> NAME [--random N]` | Sets a value: prompted (hidden), from stdin, or `N` random bytes as hex. Creates the file. |
| `unset <target> NAME` | Removes a key. |
| `names <target>` | Key names, without decrypting. |
| `edit <target>` | The decrypted file in `$EDITOR` (people only by default; agents need `"edit"` in `[agents].allow`). |
| `env [branch]` | The environment a branch deploys to. |
| `pair list\|add\|remove <target> LIST [NAME [<target>:VAR ...]]` | Rotates one key at a time in a `name=key,...` list; `add` also sets the new key in each `<target>:VAR`. |

## Checks and maintenance

| Command | What it does |
| --- | --- |
| `doctor` | Explains what keyko sees on this machine and what to fix, each finding with the command that fixes it: keyko and sops versions, the project, which key keyko would use (and its permissions and type), who you are in `[people]`, how you open each level (your key, the key server, or break-glass), agent mode, your recovery file, and `check`. Read-only and offline: it never decrypts, prompts for a passphrase, runs `key_cmd`, or contacts the key server, and works outside a project. Always exits `0`; `--json` gives `data.sections[].items[]` (`status`: `ok`, `info`, `warning`, `error`; `message`; `action`) and `data.summary` (`errors`, `warnings`). |
| `mcp` | Serves coding agents over MCP (stdio): `status`, `names`, `run`, `set_random`, `unset` and `sync` as tools. For what `[agents]` does not allow, it asks you in the agent's own interface. The agent starts it; see [Agents](agents.md#connecting-your-agent-keyko-mcp). |
| `check [--remote] [--strict]` | Every file encrypted, for exactly its recipients; `.sops.yaml` current; no stray files; every environment mapped; warns about recovery files of people no longer in `[people]`. Needs no key, so CI runs it. `--strict` fails if any legacy X25519 key remains (even without `require_pq = true`). `--remote` also compares key names with Dokploy (if configured). |
| `audit [--offline] [--json] [--strict] [--no-cache]` | Queries OSV.dev (`keyko`, `keyko-core`, `@pokedotdev/keyko`, `age`, `sops`) and GitHub Releases, and runs local key/project hygiene checks (`0600` permissions on personal, break-glass, and `agent_key_file` keys, `~/.config/keyko/config.toml` safety and `key_cmd` cached public key type, passphrase lock, `require_pq`, `max_age_days`, `check`). Advisories for `keyko` and OSV network failures (without `--offline`) exit `1`; upstream `sops`/`age` advisories and outdated releases warn with `[upstream]` and exit `0` unless `--strict` is set (silence specific upstream IDs/aliases — never `keyko` advisories — with `ignore_advisories` in `secrets/config.toml`). Caches remote results for 1 hour (`$XDG_CACHE_HOME/keyko/audit-cache.json`, mode `0600`). `--offline` skips network calls (also useful outside a project); `--json` outputs structured JSON; `--no-cache` bypasses the cache. Sends only public package names and versions — never keys, repo names, or secret values (`run`, `set`, `edit`, `check`, and the git hook remain 100% offline). |
| `recipients [target] [--full]` | The public keys that can open each file, labelled from the config (shortened by default; `--full` prints complete keys). |
| `rekey [--rotate]` | Regenerates `.sops.yaml` and re-encrypts every file for its recipients. `--rotate` also generates fresh AES-256-GCM data keys for every file (done automatically when migrating off a legacy X25519 key). |
| `merge-fix <target>` | Re-signs a file after a hand-resolved git conflict. |
| `install-hook [--force]` | Installs a git `pre-commit` hook that runs `keyko check` whenever `secrets/` is staged (`--force` replaces an existing hook not made by keyko). |

## People

| Command | What it does |
| --- | --- |
| `init [--name NAME] [--project P]` | Starts a project: `secrets/config.toml` with you in `[people]`, holding `dev`, `preview` and `production`. Creates your key if you have none. |
| `join [NAME] [--no-push] [--key-cmd CMD]` | On a terminal, asks how to get your key: a recovery or invite code, a command that prints it (password manager, keychain; presets pre-fill an editable command), or a new key. With a command (or `--key-cmd CMD`): runs it once, checks the key is in `[people]`, and saves it as `key_cmd` in `~/.config/keyko/config.toml`; refuses under agents or when `KEYKO_KEY_FILE` / `KEYKO_KEY_CMD` would override it. Without a terminal it reads a code from stdin. With a recovery code (from `recovery setup`): finds the file in `secrets/recovery/` it opens, checks it holds that person's current key, and writes it as your key file (`0600`); nothing is committed, and it refuses when you already have another key there or use `key_cmd`. With an invite code: pulls if the invite is not there yet, replaces the invite's key with yours (creating yours if needed), re-encrypts your files with new data keys, then commits `secrets/` and pushes it (`--no-push`: commit only). Without one: creates your key if you have none, and prints the `people add` command a maintainer runs to add you. |
| `people [--full]` | Each person, their public key and levels (`--full` prints complete keys). |
| `people add NAME [KEY] [--levels L,...]` | Adds someone (level `dev` unless told otherwise), gives them more levels, or replaces their key; re-encrypts the files they can now open. Replacing a key deletes the person's recovery file, which held the old key. |
| `people invite NAME [--levels L,...] [--any-level] [--no-push]` | Adds someone new under a key made for them, re-encrypts their files, commits `secrets/` and pushes it (`--no-push`: commit only), and prints a one-time code for `keyko join`. Level `dev` unless told otherwise; other levels need `--any-level`. Refuses when `secrets/` has uncommitted changes. |
| `people remove NAME [--levels L,...]` | Removes someone, or only some of their levels: their files get new data keys and lose their key, and it lists the values to rotate. Removing the person deletes their recovery file. |
| `recovery` | Who has a recovery file in `secrets/recovery/`, and whether yours is pushed. |
| `recovery setup [--no-push]` | Encrypts your personal key with a recovery code into `secrets/recovery/<you>.age` (age scrypt; `age -d` with the code opens it too), commits `secrets/` and pushes it, and prints the code once. Asks for a code you already use in another project (Enter for a new one). The code opens your key, so every level you have in every project: keep it like the key. Refuses under coding agents. |
| `recovery verify [NAME]` | Asks for a recovery code and checks that it opens the file and that the file holds the person's current key. Changes nothing. |
| `recovery rotate [--no-push]` | Replaces your recovery file with one for a new code. The old code still opens the old file in git history: if it leaked, replace your key instead. |
| `recovery remove [NAME] [--no-push]` | Deletes a recovery file (default: yours), commits and pushes `secrets/`. Same git history caveat. |
| `whoami` | Who you are in `[people]`, and who the key server sees you as and which levels it gives you. |

See [People](people.md).

## Keys and levels

| Command | What it does |
| --- | --- |
| `keygen [--out FILE] [--passphrase]` | Creates a break-glass key (default `.age/key.txt` in the main checkout, shared by worktrees); `--passphrase` encrypts it with an age passphrase and writes a `.pub` sidecar. |
| `keygen --level L [--out FILE] [--deploy] [--yes]` | Creates level `L`: its public key goes into the config, its private key to `--out FILE`, or to the key server's Dokploy service when `[dokploy.key_server]` is set. |
| `keygen --upgrade` | Upgrades your personal key file to post-quantum hybrid (`AGE-SECRET-KEY-PQ-1...`), keeping any legacy X25519 key below it so unmigrated projects keep opening, and upgrades your key in the current project. |
| `keygen --lock [--out FILE]` | Encrypts a key file at rest with an age scrypt passphrase (`KEYKO_PASSPHRASE` or prompt) and writes a `.pub` sidecar for keyless commands (`whoami`). |
| `keygen --unlock [--out FILE]` | Decrypts a passphrase-protected key file back to plaintext mode `0600` and removes its `.pub` sidecar. |
| `rotate-level L [--out FILE] [--deploy] [--yes]` | Replaces level `L`'s key: saves the new private key first, then re-encrypts every file of the level with new data keys, and lists the values the level could read. |
| `revoke <age-pubkey>` | After you remove a key from the config: rekeys, gives the files it could open new data keys, and lists the values to rotate. |

See [Key server](key-server.md#removing-someone-and-rotating-a-level).

## Dokploy

| Command | What it does |
| --- | --- |
| `sync <target> [--dry-run] [--yes] [--deploy]` | Saves a file as its Dokploy application's environment, keeping build args, build secrets and the env-file setting. Shows changes by name only. |

See [Configuration](configuration.md#optional-dokploy).

## Which key is used

For each command, keyko picks the first of these that applies:

1. **`SOPS_AGE_KEY` or `SOPS_AGE_KEY_FILE`**, when set: machines (CI, build platforms).
2. **Your own key**, for the levels `[people]` gives you (in order of precedence): `KEYKO_AGENT_KEY_FILE` (agent mode only), `KEYKO_KEY_FILE`, `KEYKO_KEY_CMD`, `agent_key_file` (agent mode only) or `key_cmd` in `~/.config/keyko/config.toml`, else `~/.config/keyko/key.txt` (`$XDG_CONFIG_HOME/keyko/key.txt`). A `.age/key.txt` in the main checkout counts as yours too when its public key is under `[people]`.
3. **The key server**, for the levels the command needs that your key does not cover. keyko asks for exactly those, once per run, and passes them to `sops` in its environment. They never reach the command `run` starts, nor the disk.
4. **The break-glass key file**: `KEYKO_BREAK_GLASS_KEY_FILE`, else `.age/key.txt` next to the main checkout. Used when there is no server, it cannot be reached, or it does not give a level you need. Commands that re-encrypt (`rekey`, `revoke`, `rotate-level`, `merge-fix`, `people`) also pass it alongside the other keys whenever the file exists, so files that are not yet encrypted for their level, as during a migration, still open.

Steps 2 and 3 combine: your key covers your levels, and the key server the rest.

sops runs with an empty private config directory (`0700`), so it never picks up a stray `~/.config/sops/age/keys.txt`. Key files with group or world permissions warn to run `chmod 600`. When a key file is passphrase-locked, set `KEYKO_PASSPHRASE` for non-interactive runs or let keyko prompt once per command (`KEYKO_PASSPHRASE` is stripped from `run`, `sops`, and `git` child environments).

### Reaching the key server

`server` must use `https://` unless it targets a loopback address (`localhost`, `127.0.0.1`, `::1`) or `KEYKO_ALLOW_INSECURE_HTTP=1` is set. The key server's `*.ts.net` name is looked up with the system resolver first. If that fails, keyko asks Tailscale's MagicDNS resolver (`100.100.100.100`) directly. The static Linux binary reads `/etc/resolv.conf` itself, so it misses the split DNS that systemd-resolved does for other programs when another VPN (Cloudflare WARP, for example) owns that file.

## Errors

Every error ends with what to do next, usually as a command to run, for example `run: keyko join` or `ask a maintainer to run: keyko people add bob --levels production`.

## JSON output (`--json`)

`--json`, before or after the command, prints one JSON object on stdout for scripts and coding agents; messages for people stay on stderr. It covers `check` (without `--remote`), `doctor`, `whoami`, `people`, `recovery` (the status listing), `audit` (its own report, unchanged) and the errors of `run` (on success, `run` is the command's own output). Any other command with `--json` fails with `JSON_UNSUPPORTED`.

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

`check` keeps its `data.findings` (`severity`, `message`, `remediation`) when it fails. `action`, when present, is the command that fixes the error, to run or hand to whoever can run it (it never includes `--json`). The exit code is `1` for errors and `2` for bad arguments. `version` changes only for incompatible changes, and codes are never renamed:

| Code | Meaning |
|---|---|
| `USAGE` | Bad arguments. |
| `JSON_UNSUPPORTED` | `--json` with a command it does not cover. |
| `NO_PROJECT` | No `secrets/config.toml` here or above (`action`: `keyko init`). |
| `CONFIG_INVALID` | `secrets/config.toml` does not parse or validate. |
| `NO_PERSONAL_KEY` | No personal key on this machine (`action`: `keyko join`). |
| `NOT_IN_PEOPLE` | Your key is not in `[people]` (`action`: the `people add` a maintainer runs). |
| `LEVEL_DENIED` | You are in `[people]` without that level (`action`: the `people add` a maintainer runs). |
| `AGENT_REFUSED` | Coding agents may not do this (`action`: the command to ask the user to run). |
| `APPROVAL_DENIED` | The user said no to an agent's request in `keyko mcp`. Do not retry. |
| `APPROVAL_REQUIRED` | In `keyko mcp` with Antigravity: call the `allow_<level>` tool the message names, which asks the user, and repeat. |
| `PASSPHRASE_REQUIRED` | The key file is locked and there is no terminal or `KEYKO_PASSPHRASE`. |
| `TARGET_NOT_FOUND` | The file does not exist (`action`: the `keyko set` that creates it). |
| `INVALID_TARGET` | Not a `.env` file under `secrets/`, or under the reserved `secrets/recovery/`. |
| `DECRYPT_FAILED` | The file would not open with the keys at hand. |
| `EXEC_FAILED` | `run` could not start the command. |
| `CHECK_FAILED` | `check` found errors (see `data.findings`). |
| `SECRETS_DIRTY` | A command that commits `secrets/` found uncommitted changes there. |
| `RECOVERY_CODE_INVALID` | Not a recovery code, or one with a typo. |
| `RECOVERY_NO_MATCH` | The recovery code opens no recovery file here. |
| `RECOVERY_STALE` | The recovery file holds an old key of its person. |
| `ERROR` | Anything without a more specific code yet. |
