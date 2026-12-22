# Migrating

- [From `.env` files](#from-env-files)
- [From plain SOPS and age](#from-plain-sops-and-age)
- [From tierkey](#from-tierkey)
- [To post-quantum keys](#to-post-quantum-keys)

## From `.env` files

Do you use a coding agent? [It can plan the migration for you](agents.md#import-env-files), without seeing a value.

1. If the project does not use keyko yet, run `keyko init`.
2. See what you have. keyko shows names, never values:

   ```bash
   keyko import --scan
   ```
3. Import each file:

   ```bash
   keyko import .env --to dev
   keyko import apps/api/.env.production --to production/api
   ```
4. Run your project with keyko, for example `keyko run dev -- pnpm dev`.
5. When everything works, delete the `.env` files. keyko lists the values that it did not import, so save the ones you still need first. Run `keyko check`, and commit `secrets/`.

**If a `.env` file was ever committed to git, rotate its values.** They stay in the history.

Use `--skip NAME,NAME` to leave some names out. Empty values are never imported.

### From another tool

If the tool can print its secrets in `.env` format, pipe them in:

```bash
doppler secrets download --no-file --format env | keyko import - --to dev
```

### Many files at once

A plan imports several files in one step. keyko reads it from stdin, so you don't need to save it. It only has names:

```bash
keyko import --plan <<'EOF'
[[import]]
from = ".env"
to = "dev"
skip = ["OLD_TOKEN"]

[[import]]
from = "apps/api/.env.production"
to = "production/api"
rename = { DB = "DATABASE_URL" }
EOF
```

| Setting | What it does |
| --- | --- |
| `from` | The `.env` file, from the root of the project. |
| `to` | The [target](configuration.md#targets). |
| `only` | Import only these names. |
| `skip` | Leave these names out. |
| `rename` | Give names a new one: `{ OLD = "NEW" }`. |
| `literal`, `expand` | How to read [values that are not clear](#values-that-are-not-clear). |
| `overwrite` | Replace these names if `secrets/` has another value. |

You can use the same file more than once, for example to split it into several targets. Every name must be imported or skipped, so nothing gets lost by accident.

### Values that are not clear

Programs do not all read `.env` files in the same way. For example, `PASS=a$b` can be a password with a `$`, or a reference to the variable `b`. The same can happen with backslashes, a `#`, backticks, quotes inside a value, and values with several lines. When a value is not clear, keyko stops and asks you to choose:

| Choice | What it does |
| --- | --- |
| `literal` | Keeps the value as it is written, without the quotes around it. |
| `expand` | Reads it as a shell does: replaces `$NAME`, `${NAME}` and `${NAME:-default}` with values from the same file, and resolves backslashes. It never runs commands. |
| `skip` | Leaves it out. |

In the command, use `--literal PASS` or `--expand PASS`.

**Line breaks.** keyko stores each value on one line, so line breaks become `\n`. If a value has several lines, such as a private key, your program must turn `\n` back into line breaks. For example, in JavaScript: `process.env.PRIVATE_KEY.replace(/\\n/g, "\n")`.

## From plain SOPS and age

For a project with its own script and a hand-written `secrets/.sops.yaml`:

1. Write `secrets/config.toml`, using the [example](configuration.md#project-settings):
   - people and their levels in `[people]`
   - CI and other machines in `[machines]`
   - the path rules of `.sops.yaml` in `[[files]]`, in the same order
   - your branches in `[[branches]]`
2. Run `keyko rekey`. It re-encrypts every file and replaces `.sops.yaml`.
3. For each key that you left out, run `keyko revoke <public-key>`. It lists the values to rotate.
4. Replace the old script in your build commands and CI with `keyko`.
5. Run `keyko check`, then commit `secrets/`.

If someone's key is in `.age/key.txt`, it keeps working once its public key is in `[people]`.

## From tierkey

keyko was called tierkey until version 0.3. Your files in `secrets/` don't change, and the old names still work:

1. Install keyko, and replace `tierkey` with `keyko` in your scripts and CI.
2. Rename the variables that start with `TIERKEY_` to `KEYKO_`. keyko warns about the ones it finds.
3. Move your key: `mv ~/.config/tierkey ~/.config/keyko`.
4. Run `keyko check`.

Old invite codes, which start with `TIERKEY-INVITE-`, still work.

If your project is from tierkey 0.1, people may be listed in `[machines]`. Move them to `[people]` with their levels, remove their names from `machines = [...]` in `[[files]]`, and run `keyko rekey`.

## To post-quantum keys

New keys are post-quantum and start with `age1pq1`. Old ones start with `age1` and still work, with a warning. A file is only protected when **all** its keys are post-quantum, so replace every one.

1. **Update keyko to 0.5 or later everywhere**: teammates, CI and builds. Older versions cannot read the new keys.
2. **People.** Each person runs this in every project, then commits and pushes `secrets/`:

   ```bash
   keyko keygen --upgrade
   ```

   It keeps the old key in the same file, so other projects still open.
3. **Machines and break-glass keys.** Create new ones with `keyko keygen --out FILE`, replace them in `secrets/config.toml`, and update `SOPS_AGE_KEY` in your CI. Then run:

   ```bash
   keyko rekey --rotate
   ```
4. **Require them.** Add `require_pq = true` to `secrets/config.toml`, and run `keyko check`.

Git history still holds files encrypted with the old keys. If a value must stay secret for many years, rotate it at its source.
