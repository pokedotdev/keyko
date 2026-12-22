# keyko

Encrypted secrets in git, shared with your team.

keyko keeps your project's `.env` files in the repository, encrypted with [SOPS](https://github.com/getsops/sops) and [age](https://age-encryption.org). Each person opens them with their own key. There is no server to run and no account to create.

```bash
keyko set dev DATABASE_URL     # asks for the value and encrypts it into secrets/dev.env
keyko run dev -- pnpm dev      # runs a command with the values in its environment
```

- **Secrets live in git.** Names are readable and values are encrypted, so a diff shows which secret changed and who changed it.
- **Access goes by level.** Each file belongs to a level, such as `dev` or `production`, and you choose who opens each one.
- **Values stay out of sight.** `keyko run` gives them only to the command you start, and no command prints them.
- **Ready for coding agents.** Agents open only `dev`. For anything else, they ask you.
- **Post-quantum keys.** New keys use age's hybrid ML-KEM-768 + X25519.

## Install

| With | Run |
| --- | --- |
| npm | `pnpm add -D @pokedotdev/keyko`, then `pnpm exec keyko` |
| Cargo | `cargo binstall keyko`, or `cargo install keyko` to build it |
| Nix | Add the flake `github:pokedotdev/keyko` and use `packages.${system}.default` |
| A binary | Download it from [Releases](https://github.com/pokedotdev/keyko/releases), or [pin it in your project](docs/machines.md#without-npm) |

keyko runs on Linux and macOS, on x64 and arm64. It needs `sops` 3.12 or later. If you don't have it, keyko downloads a pinned version into the project's `.cache/` and verifies its checksum.

## Quick start

```bash
keyko init                       # creates secrets/config.toml, with you in it
keyko set dev DATABASE_URL       # asks for the value, hidden
keyko run dev -- pnpm dev        # runs with the values
keyko check                      # makes sure everything is encrypted
git add secrets && git commit -m "Add DATABASE_URL"
```

Do you already have `.env` files? [Import them](docs/migrating.md#from-env-files) with `keyko import .env --to dev`, or [ask your coding agent](docs/agents.md#import-env-files) to move them all.

Run `keyko install-hook` to check automatically before each commit that changes `secrets/`.

## Add a teammate

```bash
keyko people invite bob          # you: adds bob to dev, pushes, and prints a one-time code
keyko join                       # bob, in a clone: pastes the code
```

Send the code privately. Bob gets a key of their own, and the code stops working once it is used. You can also add people [without sending anything secret](docs/people.md#with-their-public-key).

```bash
keyko people add bob --levels production    # give another level
keyko people remove bob                     # remove bob, and list the values to rotate
```

## Set up a new machine

```bash
keyko recovery setup             # once, on a machine that has your key: prints a recovery code
keyko join                       # on the new machine, in your clone: paste the code
```

You need neither your old machine nor a teammate. If you keep your key in a password manager, `keyko join` can read it from there.

## Work with coding agents

Claude Code, Codex, Antigravity and others can open only `dev` by default. Connect keyko once, and your agent can ask you for the rest in its own interface:

```bash
claude mcp add keyko -- keyko mcp
```

See [Agents](docs/agents.md) for other agents and for what they may do.

## Documentation

| Guide | What it covers |
| --- | --- |
| [People](docs/people.md) | Your key, teammates and new machines |
| [Agents](docs/agents.md) | What agents may do, and how they ask you |
| [CI and builds](docs/machines.md) | GitHub Actions, Cloudflare Pages and similar |
| [Configuration](docs/configuration.md) | `secrets/config.toml` and your personal settings |
| [Commands](docs/commands.md) | Every command, JSON output and error codes |
| [Migrating](docs/migrating.md) | From `.env` files, from plain SOPS, from tierkey, or to post-quantum keys |
| [Development](docs/development.md) | Building, testing and releasing keyko |

## Good to know

- **Git keeps history.** Someone you remove can still read the old versions they had access to. Rotate the values that `keyko people remove` lists.
- **Changing access is a commit.** It re-encrypts files, so someone who can open them has to do it.
- **Codes are secrets.** An unused invite code opens the levels it gives. A recovery code opens everything you can.
- **Branches can use build secrets.** Anyone who can push a branch can use the secrets its build opens.
- **Agent limits are a guardrail.** An agent that controls your shell can get around them. For a real boundary, [give it its own key](docs/agents.md#give-an-agent-its-own-key).

## License

[MIT](LICENSE)
