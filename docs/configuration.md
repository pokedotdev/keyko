# Configuration

keyko has two configuration files:

- [`secrets/config.toml`](#project-settings): the project's settings, committed to git.
- [`~/.config/keyko/config.toml`](#personal-settings): your own settings, only on your machine. Optional.

## Project settings

`keyko init` creates `secrets/config.toml` with everything you need to start. This is a larger example:

```toml
project = "myapp"
require_pq = true                       # only accept post-quantum keys

# Who can open each level. `keyko people` manages these lines.
[people]
alice = { key = "age1pq1...", levels = ["dev", "preview", "production", "ops"] }
bob = { key = "age1pq1...", levels = ["dev"] }

# Keys of machines, such as CI runners.
[machines]
ci = "age1pq1..."

# The level of each file under secrets/. The first match wins, and `*` also matches slashes.
[[files]]
path = "dev.env"
level = "dev"

[[files]]
path = "ops.env"
level = "ops"

[[files]]
path = "production/*"
level = "production"
machines = ["ci"]

[[files]]
path = "*"
level = "preview"

# The environment of each branch. The first match wins.
[[branches]]
branch = "main"
env = "production"

[[branches]]
branch = "*"
env = "preview"
```

| Setting | What it does |
| --- | --- |
| `project` | The project's name. Required. |
| `[people]` | Each person's public key and levels. See [People](people.md). |
| `[machines]` | Public keys of machines. See [CI and builds](machines.md). |
| `[[files]]` | The level of each file, and the machines that can open it. |
| `[[branches]]` | The environment of each branch. An environment is a folder in `secrets/`. |
| `[agents]` | What coding agents may do. See [Agents](agents.md#change-what-agents-may-do). |
| `[dokploy]` | Your Dokploy applications. See [Dokploy](#dokploy). |
| `auto` | The file that the target `auto` opens. Default: `"{env}/pages.env"`. |
| `break_glass` | Public keys that open every file, for emergencies. Keep their private keys offline. |
| `require_pq` | Refuses old keys that are not post-quantum. |
| `max_age_days` | `keyko check` warns about files not rotated in this many days. |
| `ignore_advisories` | Advisories about `sops` or `age` that `keyko audit` should ignore, for example `["GHSA-jgf3-f6rg-8x3h"]`. |

After editing `[people]`, `[machines]`, `[[files]]` or `break_glass` by hand, run `keyko rekey` to re-encrypt the files.

### Levels

A level is a name you choose, such as `dev` or `production`. `[[files]]` gives each file a level, and `[people]` gives each person their levels. Every level needs at least one person.

A file can be opened by the people with its level, the machines in its rule and the `break_glass` keys. `keyko recipients` shows the list for each file.

### Targets

Most commands take a target, which names a file in `secrets/`:

| Target | File |
| --- | --- |
| `dev` | `secrets/dev.env` |
| `production/api` | `secrets/production/api.env` |
| `auto` | The file for the current branch, from `auto` and `[[branches]]` |
| A path | That `.env` file |

### Files keyko manages

Do not edit these by hand:

- `secrets/.sops.yaml` is generated from `config.toml`, so that plain `sops` works too.
- `secrets/recovery/` holds [recovery files](people.md#with-a-recovery-code).

### Dokploy

keyko works with any hosting: run your deploy command with `keyko run`. If you use [Dokploy](https://dokploy.com), keyko can also save a file as the environment of an application:

```toml
[dokploy]
url = "https://dokploy.example.com"
credentials = "ops.env"                 # the file that holds DOKPLOY_API_KEY (this is the default)

[dokploy.apps]
"production/api.env" = "<applicationId>"
```

Then `keyko sync production/api` shows which names change, asks, and saves them. `keyko check --remote` compares the names with Dokploy.

The URL must use `https://`, except on your own machine.

## Personal settings

`~/.config/keyko/config.toml` is for keys that are not in the default file. Make it private with `chmod 600`.

```toml
# A command that prints your key, for example from a password manager.
key_cmd = ["op", "read", "op://Private/keyko/private-key"]

# A separate key for coding agents.
agent_key_file = "~/.config/keyko/agent-key.txt"

# Let coding agents run key_cmd. Default: false.
allow_agent_key_cmd = false
```

`keyko join --key-cmd '<command>'` checks the command and writes `key_cmd` for you.

keyko remembers the public key that `key_cmd` gives, in `~/.config/keyko/key_cmd.pub`. Commands that only need to know who you are, such as `keyko people`, don't run it again.

## Environment variables

| Variable | What it does |
| --- | --- |
| `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE` | The key to use instead of yours, for machines. |
| `KEYKO_KEY_FILE` | Your key file. |
| `KEYKO_KEY_CMD` | The command that prints your key. |
| `KEYKO_AGENT_KEY_FILE` | The key file for coding agents. |
| `KEYKO_BREAK_GLASS_KEY_FILE` | The break-glass key file. Default: `.age/key.txt` in the main checkout. |
| `KEYKO_PASSPHRASE` | The passphrase of a locked key file. |
| `KEYKO_AGENT` | Set it to `1` to turn on [agent mode](agents.md). |
| `KEYKO_SOPS` | The `sops` program to use. |
| `DOKPLOY_API_KEY`, `DOKPLOY_URL` | Used instead of the ones in your [Dokploy settings](#dokploy). |
| `XDG_CONFIG_HOME` | Where your settings are, if not in `~/.config`. |

### Which key is used

keyko takes the first of these that is set:

1. `SOPS_AGE_KEY` or `SOPS_AGE_KEY_FILE`
2. `KEYKO_AGENT_KEY_FILE`, only for agents
3. `KEYKO_KEY_FILE`
4. `KEYKO_KEY_CMD`
5. `agent_key_file`, only for agents
6. `key_cmd`
7. `~/.config/keyko/key.txt`

If that key does not open a file, keyko tries the break-glass key, when it is on your machine.
