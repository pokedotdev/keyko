# Key server (experimental)

> **Experimental.** The key server may change in any release, and most projects don't need it. To share secrets with your team, use [personal keys](people.md), which need no server.

With a key server, each level has one shared key, kept on a small server that only your [Tailscale](https://tailscale.com) network can reach. People get access through your Tailscale policy instead of a commit in the project.

- [How it works](#how-it-works)
- [Set up the server](#set-up-the-server)
- [Add it to a project](#add-it-to-a-project)
- [Add a teammate](#add-a-teammate)
- [Remove someone or rotate a level](#remove-someone-or-rotate-a-level)
- [Server reference](#server-reference)

## How it works

```
                 tailnet (WireGuard)               your server
 keyko run ──────────────────────────▶ tailscale serve ──▶ keyko-server
   │  GET /v1/keys/myapp?levels=dev     adds Tailscale-User-Login      127.0.0.1:8787
   │                                        and Tailscale-App-Capabilities  │ keys from env
   ▼                                                                         │
 sops decrypt secrets/dev.env  ◀── SOPS_AGE_KEY (in sops's environment only) ┘
```

1. keyko asks the server for the levels that the command needs.
2. `tailscale serve` tells the server who is asking, and which levels your policy gives them.
3. keyko keeps the key in memory for that command. It never writes it to disk or passes it to the command that `run` starts.

The server logs who asked for which levels, never a key.

**Only `tailscale serve` may reach the server**, because the server trusts the identity that it adds to each request. For that reason, it listens only on `127.0.0.1` by default.

## Set up the server

You need Tailscale 1.92 or later where the server runs.

### 1. Tailscale policy

In the Tailscale admin console, under **Access controls**, add what you need from [`deploy/policy.hujson`](../deploy/policy.hujson): a group for each project's people, the tag `tag:keyko` for the server, and grants like this one:

```jsonc
{
  "src": ["group:myapp-dev"],
  "dst": ["tag:keyko"],
  "ip": ["tcp:443"],
  "app": {
    "github.com/pokedotdev/keyko/cap/keyko": [
      { "projects": { "myapp": ["dev", "preview"] } }
    ]
  }
}
```

- A person in several groups gets the levels of all of them.
- `"*"` means every project or every level. Use it with care.
- Tagged devices, such as CI runners, can get levels too.

### 2. Auth key

Under **Settings > Keys**, create an auth key that is not reusable and not ephemeral, with the tag `tag:keyko`. The server uses it only the first time it connects.

### 3. Run it

Choose one of these. Then check it from a machine in your tailnet:

```bash
curl https://keyko.<tailnet>.ts.net/healthz
```

If Tailscale named the server `keyko-1`, an old machine still has the name. Remove that machine, or use the new name in your projects.

#### Docker Compose (recommended)

[`deploy/compose.yaml`](../deploy/compose.yaml) runs the server next to its own Tailscale container, so nothing else can reach it:

```bash
git clone https://github.com/pokedotdev/keyko && cd keyko/deploy
cat > .env <<'ENV'
TS_AUTHKEY=tskey-auth-...
KEYKO_KEY__MYAPP__DEV=AGE-SECRET-KEY-PQ-1...
ENV
chmod 600 .env
docker compose up -d --build
```

After changing `.env`, run `docker compose up -d` again.

#### Dokploy

Create a **Compose** service from this repository, with the compose path `./deploy/compose.yaml`. Set `TS_AUTHKEY` and the `KEYKO_KEY__...` variables in its **Environment**, and deploy.

keyko can save level keys there for you. Add this to the project, next to the [Dokploy settings](configuration.md#dokploy):

```toml
[dokploy.key_server]
kind = "compose"          # or "application"
id = "<composeId>"
```

Then `keygen --level` and `rotate-level` save keys to that service, and `--deploy` restarts it.

#### A binary on a machine in your tailnet

Any program on that machine could reach the server and pretend to be someone else, so prefer Docker Compose on shared machines.

Download `keyko-server-linux-<arch>` from a [release](https://github.com/pokedotdev/keyko/releases), keep the keys in a file that only root can read, and run it, for example with systemd:

```ini
# /etc/systemd/system/keyko.service
[Service]
ExecStart=/usr/local/bin/keyko-server
EnvironmentFile=/etc/keyko/keys.env
DynamicUser=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Then publish it in your tailnet:

```bash
tailscale serve --bg --https=8443 --accept-app-caps=github.com/pokedotdev/keyko/cap/keyko http://127.0.0.1:8787
```

In this case, projects use `https://<host>.<tailnet>.ts.net:8443`, and the policy grant uses that machine in `dst` and `tcp:8443` in `ip`.

## Add it to a project

1. In `secrets/config.toml`, add the server and the levels it serves. Leave each key empty for now:

   ```toml
   project = "myapp"
   server = "https://keyko.<tailnet>.ts.net"

   [levels]
   dev = ""
   production = ""

   [[files]]
   path = "dev.env"
   level = "dev"

   [[files]]
   path = "*"
   level = "production"
   ```

   With a key server, `[people]` is optional.

2. Create the key of each level. The public key goes into `config.toml`, and the private key into a file:

   ```bash
   keyko keygen --level dev --out dev-key.txt
   keyko keygen --level production --out production-key.txt
   ```

3. Put the last line of each file on the server, as `KEYKO_KEY__MYAPP__DEV` and `KEYKO_KEY__MYAPP__PRODUCTION`. Restart the server and delete the files. With `[dokploy.key_server]`, use `--yes --deploy` instead of `--out`, and keyko does this step.

4. If the project already had secrets, run `keyko rekey`.

5. Check it, then commit `secrets/`:

   ```bash
   keyko whoami        # your Tailscale login and your levels
   keyko check
   ```

### Together with personal keys

A project can use both. This is how each level opens:

| The level is in | Opens with |
| --- | --- |
| `[levels]` only | The key server |
| `[people]` only | The key of each person who has it |
| Both | Your own key if you have the level, and the key server for everyone else |

If the server cannot be reached, keyko tries the break-glass key, when it is on your machine.

### Moving from plain SOPS

Follow [Migrating](migrating.md#from-plain-sops-and-age), with these differences:

- Put the maintainer's public key in `break_glass`. It opens the files until the levels exist.
- Create the levels as above before you run `keyko rekey`.
- Run `keyko revoke <public-key>` for each personal key, except the break-glass one.

### Agents

Agents only ask the server for the levels in [`[agents].levels`](agents.md#change-what-agents-may-do), and for those you accept in `keyko mcp`. They cannot create or rotate level keys, unless `allow` includes `"keygen"` or `"rotate"`.

## Add a teammate

1. In the Tailscale policy, add their login to the project's group.
2. They install Tailscale and keyko, and log in to Tailscale.
3. In the project, `keyko whoami` shows their levels.

Nothing changes in the project. A new machine works the same way.

## Remove someone or rotate a level

Remove them from the group in the Tailscale policy. They can no longer ask for keys, but they may have kept the ones they had. So rotate each level they could open:

```bash
keyko rotate-level preview --out new-preview-key.txt    # any hosting
keyko rotate-level preview --deploy                     # with [dokploy.key_server]
```

This creates a new key, re-encrypts the files of that level and lists the values it could open.

1. With `--out`, put the new key on the server **before** the old one, separated by a comma.
2. Commit `secrets/`.
3. Rotate the listed values at their source, because git history keeps the old files.
4. Remove the old key from the server when no branch needs it.

If they are also in `[people]`, run [`keyko people remove`](people.md#change-or-remove-access) too.

### To post-quantum keys

Update the server to 0.5 or later first: older versions do not start with the new keys. Then run `keyko rotate-level` for each level, and follow [the other steps](migrating.md#to-post-quantum-keys).

## Server reference

| Variable | Default | What it does |
| --- | --- | --- |
| `KEYKO_KEY__<PROJECT>__<LEVEL>` | | The private keys of a level, newest first, separated by commas. Names are in capitals, with `_` instead of `-`. |
| `KEYKO_LISTEN` | `127.0.0.1:8787` | The address it listens on. |
| `KEYKO_ALLOW_NON_LOOPBACK` | | Set it to `1` to listen on another address. |
| `KEYKO_CAPABILITY` | `github.com/pokedotdev/keyko/cap/keyko` | The Tailscale capability it reads. If you change it, also change it in the policy and in `serve.json` or `--accept-app-caps`. |
| `KEYKO_ACCESS_FILE` | | A file that gives levels by login (see below). |
| `KEYKO_LOG_FORMAT` | `text` | `text` or `json`. |

| Request | Returns |
| --- | --- |
| `GET /v1/keys/<project>?levels=a,b` | The keys of those levels that the caller may use, or 403. |
| `GET /v1/access/<project>` | The levels the caller may use. |
| `GET /healthz` | Whether the server is running. |

### Without capabilities

If your setup cannot pass Tailscale capabilities, list the logins in a TOML file and set `KEYKO_ACCESS_FILE` to its path:

```toml
[users."alice@github"]
myapp = ["dev", "preview"]
```

### On your side

- `KEYKO_SERVER` replaces `server` from `config.toml`.
- The address must use `https://`, except on your own machine. For local tests, `KEYKO_ALLOW_INSECURE_HTTP=1` allows `http://`.
- If your system cannot find the `*.ts.net` name, keyko asks Tailscale's own DNS (`100.100.100.100`). This helps when another VPN controls your DNS.

### Coming from tierkey

The server still accepts the old capability, `github.com/pokedotdev/tierkey/cap/tierkey`, and the `TIERKEY_KEY__...` variables. To move, add the new capability to the policy and to `serve.json`, update the server, then remove the old one. New keys are saved as `KEYKO_KEY__...`, together with the old ones, so you can delete the old variables afterwards.
