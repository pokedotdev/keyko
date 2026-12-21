# Configuration

keyko looks for `secrets/config.toml` in the current directory or above it. `keyko init` writes a starting one.

## A full example

```toml
# secrets/config.toml
project = "myapp"                          # the project's name on the key server
require_pq = true                          # require post-quantum hybrid age1pq1... keys (set by `keyko init`)
# max_age_days = 90                        # warn in `keyko check` when a file has not been rotated within N days
# ignore_advisories = ["GHSA-jgf3-f6rg-8x3h"] # silence specific upstream advisory IDs or aliases in `keyko audit`
server = "https://keyko.example.ts.net"    # the key server (https:// required outside loopback); KEYKO_SERVER overrides it
auto = "{env}/pages.env"                   # what `run auto` opens (the default)

# Maintainers' break-glass public keys: they open every file. The private keys stay offline.
break_glass = ["age1pq1..."]

# Levels with a shared key. Public keys here, private keys on the key server.
[levels]
dev = "age1pq1..."
preview = "age1pq1..."
production = "age1pq1..."

# People who open files with their own key, by level. `keyko people add` writes these lines.
[people]
alice = { key = "age1pq1...", levels = ["dev", "ops"] }
bob = { key = "age1pq1...", levels = ["dev"] }

# Machines that hold their own private key (SOPS_AGE_KEY): CI, build platforms.
[machines]
ci = "age1pq1..."
pages-preview = "age1pq1..."

# Which level each file under secrets/ belongs to. The first matching glob wins; `*` matches
# slashes too, as in bash's [[ == ]].
[[files]]
path = "dev.env"
level = "dev"

[[files]]
path = "ops.env"          # deploy credentials, e.g. a hosting API key
level = "ops"

[[files]]
path = "production/*"
level = "production"
machines = ["ci"]

[[files]]
path = "*"                # staging, preview and branch environments
level = "preview"
machines = ["pages-preview"]

# Branch globs to environments; the first match wins. Every directory under secrets/ must be
# one of these environments, except secrets/recovery/ (reserved, see below).
[[branches]]
branch = "main"
env = "production"

[[branches]]
branch = "staging/*"
env = "staging"

[[branches]]
branch = "*"
env = "preview"
```

`project` is required, and so is `[levels]` or `[people]` (or both). A project without a key server leaves out `server` and `[levels]`; one without per-person keys leaves out `[people]`.

`secrets/recovery/` is reserved for recovery files (`<person>.age`): it cannot be an environment or hold `.env` files, and `keyko check` accepts the `.age` files directly inside it.

New keys use hybrid post-quantum `age` (`ML-KEM-768 + X25519`, `age1pq1...`). Legacy X25519 keys (`age1...`) remain accepted for backwards compatibility unless `require_pq = true` is set (which `keyko init` sets by default when your personal key is post-quantum). See [Migrating](migrating.md#to-post-quantum-keys).

Optional policy keys:

- `require_pq = true`: blocks `keyko check`, `set`, `edit`, `unset` (when files still contain legacy recipients), and adding legacy keys while still allowing migration commands (`keygen --upgrade`, `rotate-level`, `rekey`).
- `max_age_days = N`: makes `keyko check` warn when a file's `sops_lastmodified` date is older than `N` days, prompting you to run `keyko rekey --rotate` and rotate long-lived secrets.
- `ignore_advisories = [...]`: silences matching upstream `sops` or `age` advisory IDs or aliases in `keyko audit` (never silences `keyko`'s own advisories).
- `server`: must use `https://` for remote hosts (loopback `http://` is allowed, or set `KEYKO_ALLOW_INSECURE_HTTP=1` for local tests).
- `[agents]`: relaxes default coding-agent guardrails (`levels = ["dev"]`, `allow = []`, `allow_break_glass = false`). See [Agents](agents.md#configuring-agent-permissions-agents).

## Levels

A level is whatever the `[[files]]` rules name. How it opens depends on where it appears:

| The level is in | It opens with | Needs the key server |
| --- | --- | --- |
| `[levels]` only | Its shared key, from the key server. | Yes |
| Someone's `levels` in `[people]` only (`ops` above) | The own key of each person given it. | No |
| Both | The person's own key for them; the key server for everyone else. | Only for people not given it |

Every level a rule uses must have a shared key or at least one person. A level listed with an empty key (`dev = ""`) is one not created yet, as during a [migration](migrating.md); `keyko keygen --level dev` creates it, and `check` reports it until then.

## Who each file is encrypted for

Each file is encrypted for, in this order:

1. its level's shared key, if it has one;
2. the people given its level;
3. the machines its rule lists;
4. the break-glass keys.

`keyko recipients` shows them for each file, labelled.

## `.sops.yaml`

`secrets/.sops.yaml` is generated from `config.toml` (`keyko rekey` writes it), so plain `sops` agrees with keyko. Do not edit it by hand; `keyko check` fails when it is stale.

## Targets

Commands take a target, which names a `.env` file under `secrets/`:

| Target | File |
| --- | --- |
| `dev` | `secrets/dev.env` |
| `<env>/<file>`, e.g. `production/api` | `secrets/production/api.env` |
| `auto` | The `auto` file of the current branch's environment. The branch comes from `CF_PAGES_BRANCH`, then the GitHub Actions branch, then git. |
| A path | A `.env` file under `secrets/`. |

## Optional: Dokploy

keyko works with any hosting. If yours is [Dokploy](https://dokploy.com), keyko can also push files to applications (`sync`, `check --remote`) and save new level keys straight to the key server (`keygen --level`, `rotate-level`):

```toml
[dokploy]
url = "https://dokploy.example.ts.net"        # DOKPLOY_URL overrides it; https:// required outside loopback (or KEYKO_ALLOW_INSECURE_HTTP=1)
credentials = "ops.env"                       # holds DOKPLOY_API_KEY (the default)

[dokploy.apps]                                # files to Dokploy application IDs
"production/api.env" = "<applicationId>"

[dokploy.key_server]                          # where keyko-server runs
kind = "compose"                              # or "application"
id = "<composeId>"
```

Elsewhere, use `run` to hand the values to your platform's own CLI or deploy script, which read them from their environment (`keyko run production/api -- ./deploy.sh`), and place level keys with `--out FILE`.

## User-local configuration (`~/.config/keyko/config.toml`)

Personal key settings live in `$XDG_CONFIG_HOME/keyko/config.toml` (defaults to `~/.config/keyko/config.toml`) and are never committed to git. Set permissions to `0600` (`chmod 600 ~/.config/keyko/config.toml`); keyko refuses group- or world-writable config files and symlinks.

```toml
# ~/.config/keyko/config.toml
# External command that prints your age private key(s) on stdout (argv list recommended, or shell string).
# Works with 1Password (`op`), Bitwarden (`bw`), macOS Keychain, GNOME Keyring, pass, etc.
# `keyko join --key-cmd '<command>'` (or its "Password manager" option) checks the key is yours
# and writes this line for you, as a shell string.
key_cmd = ["op", "read", "op://Private/keyko/private-key"]

# Optional: dedicated low-privilege key file used automatically in agent mode (e.g. dev-only key).
agent_key_file = "~/.config/keyko/agent-key.txt"

# Optional: allow coding agents to invoke key_cmd (default: false).
allow_agent_key_cmd = false
```

- **Auto-cached public key:** the first time `key_cmd` runs, keyko caches the derived public key(s) in `~/.config/keyko/key_cmd.pub` alongside a SHA-256 hash of `key_cmd`. Metadata commands (`whoami`, `people`, `audit`) and key-server-backed runs use that cache without invoking `key_cmd` again; changing `key_cmd` invalidates it automatically.
- **Environment overrides:** `KEYKO_KEY_CMD` (shell string) and `KEYKO_AGENT_KEY_FILE` override the corresponding user config fields. Explicit `KEYKO_KEY_FILE` takes precedence over `key_cmd` and `agent_key_file` from config; `SOPS_AGE_KEY` / `SOPS_AGE_KEY_FILE` take precedence over everything.
