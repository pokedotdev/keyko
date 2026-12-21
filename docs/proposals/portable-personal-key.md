# Proposal: portable personal key

Status: implemented. The groundwork shipped in 0.5.3 (`secrets/recovery/` reserved and accepted
by `keyko check`); recovery codes, restore in `keyko join`, the command source and the lifecycle
cleanup shipped in 0.6.0 (#5–#8).

## Goal

Set up a new machine and open your levels **without access to a machine that already holds your
key and without a teammate's help**, and without a server, Tailscale, or a specific vendor.

Today a new machine needs one of:

- a copy of `~/.config/keyko/key.txt` from another machine;
- `key_cmd` pointing at a password manager, configured by hand in `~/.config/keyko/config.toml`;
- `keyko join` + a maintainer running `keyko people add <you> <new key>` (re-encrypts files, commit,
  push).

## Idea

The personal key (one per person, for every project) is what travels. A new machine gets it from
one of two sources, both chosen in `keyko join`:

1. **Recovery code.** The key is stored in the repository, encrypted with a random high-entropy code
   that Keyko generates and you keep (password manager, paper).
2. **Any command that prints the key.** A password manager, an OS keychain or anything else, through
   the existing `key_cmd`. Vendors appear only as presets that fill in the command.

Neither changes the encrypted files in `secrets/`: no `updatekeys`, no rotation, no push to add a
machine. Both keep the post-quantum hybrid key (scrypt is symmetric; `key_cmd` returns the key
as is).

## User experience

One-time, on a machine that has your key:

```text
$ keyko recovery setup
Your recovery code (shown once; store it in your password manager or on paper):

  KEYKO-RECOVERY-7K3M-Q9XW-2HDF-8RTA-VN4C-J6PB-Y

✓ Wrote secrets/recovery/alice.age
✓ Committed and pushed: a new machine restores your key with keyko join
```

On any new machine:

```text
$ git clone git@github.com:acme/storefront.git && cd storefront
$ keyko join
How do you want to get your key?
  › Recovery code                        set up this machine with your code
    Password manager or other command
    Invite code
    New key (a maintainer adds it)

Recovery code (hidden): ****
✓ Restored your key as alice (levels: dev, staging)
✓ Saved to ~/.config/keyko/key.txt
```

- The menu starts on the best available option: "Recovery code" when `secrets/recovery/<you>.age`
  exists, "Invite code" when `[people]` lists you as invited, otherwise "New key".
- A pasted code is recognized by its prefix (`KEYKO-RECOVERY-` / `KEYKO-INVITE-`), so choosing the
  wrong option does not matter.
- Without a terminal, `join` keeps today's behavior: it reads a code from stdin.
- The menu is numbered (Enter takes the default) and only appears on a terminal. `keyko join
  --key-cmd CMD` uses a command without asking, for scripts and tests.
- The personal key is the same for every project, so restoring it in one repository restores access
  to all of them.

When a command fails because no personal key exists, the error points to `keyko join` and names the
options available in this project.

### Password manager or other command

```text
Command that prints your key:
  › 1Password        op read op://Private/keyko/private-key
    Bitwarden        bw get notes keyko-private-key
    pass             pass show keyko/private-key
    macOS Keychain   security find-generic-password -s keyko -w
    Secret Service   secret-tool lookup service keyko
    Custom command
```

A preset only pre-fills an editable command; nothing else depends on the vendor, and "Custom
command" accepts anything that prints an age key. Keyko then:

1. Runs the command once and checks that the key's public key equals `[people].<you>.key`.
2. Writes `key_cmd` to `~/.config/keyko/config.toml` (the existing field, with its existing public
   key cache and agent rules).

Putting the key into the manager in the first place stays the user's job; Keyko only reads.

## Commands

| Command | What it does |
|---|---|
| `keyko join` | Gets your key on a new machine (menu above). |
| `keyko recovery setup` | Generate a code, write `secrets/recovery/<you>.age`, commit and push (`--no-push`). Asks whether to reuse a code from another project, so one code covers all of them. |
| `keyko recovery verify` | Ask for the code and confirm it opens your file and matches your key in `[people]`. Writes nothing. |
| `keyko recovery rotate` | New code, new file (see the limits below: it does not revoke the old code). |
| `keyko recovery remove` | Delete your file (same limits). |
| `keyko recovery` | Status: who has a recovery file, and whether yours is pushed to the remote. |

### Commit and push

`recovery setup`, `rotate` and `remove` commit `secrets/` and push it, like `people invite`, with
`--no-push` to only commit. Reason: the file is useless until it is on the remote. If it stays local
and the machine is lost, the user finds out exactly when they need it. When the push fails, for
example on a protected branch, the commit stays and the output says to push it or open a pull
request; `keyko recovery` keeps reporting "not pushed yet" until it is on the remote.

### Restore steps (recovery code)

1. Resolve the person: git `user.name`, else ask among the people with a recovery file.
2. Decrypt `secrets/recovery/<person>.age` with the code.
3. Check that its public key equals `[people].<person>.key`. Otherwise fail with "the recovery file
   is stale; set it up again from a machine with your current key".
4. Write `~/.config/keyko/key.txt` (0600). Refuse when a different key is already there or `key_cmd`
   is set (`--force` to replace). Offer `--lock` to protect it with a local passphrase.
5. No change to the repository.

## Layout

Everything stays in `secrets/`:

```text
secrets/
├── config.toml
├── .sops.yaml
├── dev.env
├── production/
│   └── api.env
└── recovery/
    └── alice.age
```

- `secrets/recovery/<person>.age`: the personal key file (the same text as `key.txt`) encrypted with
  age scrypt, ASCII-armored, so `age -d` opens it with the code even without Keyko.
- `recovery` becomes a reserved name: config validation rejects an environment called `recovery`.
- `secrets/config.toml` does not change: `deny_unknown_fields` would make older clients reject the
  whole config.
- Code: 128 random bits, Crockford base32, grouped for typing, with a `KEYKO-RECOVERY-` prefix. Case
  and dashes are ignored on input.

### Older clients

Current releases of `keyko check` report any non-`.env` file under `secrets/` as an error and any
directory there as an environment missing from `[[branches]]`. The pre-commit hook would then block
teammates who have not upgraded. Other commands (`run`, `edit`, `set`, `rekey`) only look at `.env`
files and are unaffected.

Plan:

1. **Patch release (done, 0.5.3):** `check` accepts `.age` files in `secrets/recovery/`, and
   `recovery` is reserved as an environment name and as a `[[files]]` path.
2. **Feature release later:** recovery codes and the new `join`. `recovery setup` warns that
   teammates on releases before 0.5.3 will see `check` errors until they upgrade. Leave some time
   between the two releases.

## Naming

"Recovery" stays, for the command, the code and the directory:

- It is the term people know for this pattern (GitHub recovery codes, Apple and Element recovery
  keys): a long random code you store safely and use when you have no other device.
- It signals how to treat the code. A neutral name ("access code", "sync code") invites careless
  handling of something equivalent to a private key.
- `secrets/recovery/` is already reserved in 0.5.3; renaming it would need another patch release.

Its weak point is that it sounds like an emergency, while it is the normal way to set up a new
machine. The interface handles that: `keyko join` offers it as the regular path ("set up this
machine with your code"), not as a fallback.

Docs must keep it apart from `break_glass`: break-glass is the project's emergency access; a
recovery code is your own personal key, carried to any machine.

Rejected: `sync` and `roaming` (nothing is synced), `vault` (vague, collides with HashiCorp Vault),
`escrow` (jargon), `backup` / `secrets/keys/` (accurate, but not worth redoing 0.5.3).

## Security model

- **The code is equivalent to your personal key, for every project.** Store it as such.
- **The encrypted file is visible to everyone who can read the repository** (teammates, and the
  public for public repositories), who can try to guess the code offline. That is why the code is
  generated with 128 bits of entropy and user-chosen passphrases are not accepted.
- **Git history keeps old files.** Rotating or removing the code does not revoke an old one: the old
  file in history still opens with it. A leaked code is handled like a leaked key: new personal key
  (`keyko keygen` + `keyko people add <you> <new key>` in each project), which also makes every
  recovery file for the old key useless, then rotate the values it could read.
- **Coding agents.** `recovery setup`, `recovery rotate` and `join` refuse to run in agent mode, so a
  code is never printed into or read from an agent transcript, and an agent cannot set `key_cmd`.
- **Commands are never taken from the repository.** `key_cmd` is written only to the user's own
  config, from what the user typed or picked.
- **Cleanup.** `keyko people remove <person>` (removing the person, not just some levels) also
  deletes their recovery file. Replacing someone's key with `keyko people add` deletes it as well,
  since it would be stale.
- **`keyko check`** warns about a recovery file whose person is not in `[people]`. It cannot check
  freshness without the code; `join` and `recovery verify` do.

## Alternatives considered

- **Per-device keys as SOPS recipients.** Allows revoking one machine, but every new machine
  re-encrypts every file of its levels and needs a push, with merge conflicts when two people do it
  at once. Revoking a machine still requires rotating values, since it could read git history. Not
  needed for portability; can come later on top of this.
- **Recovery key as an extra SOPS recipient.** Same repository churn when adding a machine, plus a
  second key per person in every file.
- **Platform passkeys (iCloud Keychain, Google Password Manager).** Usable from a CLI only through a
  browser or native app bound to a domain you control (Relying Party ID), which is infrastructure.
- **Hardware keys (age plugins for YubiKey, Secure Enclave, TPM).** Good option later, but current
  plugins use classical keys, a regression from `age1pq1` under `require_pq`.

## Implementation plan

0. Done in 0.5.3 (#3): `check` accepts `secrets/recovery/*.age`; `recovery` reserved.
1. PR: create and check codes. Code generation and parsing (`KEYKO-RECOVERY-`) reusing
   `encrypt_passphrase` / `decrypt_passphrase`; `keyko recovery setup`, `verify`, `rotate`,
   `remove` and status, with commit and push; agent-mode guards.
2. PR: restore on a new machine. The `keyko join` menu with recovery codes; the missing-key error
   points to `join`.
3. PR: password managers. The generic "command that prints your key" source with presets,
   verification against `[people]`, and writing `key_cmd`.
4. PR: lifecycle and docs. Cleanup in `people remove` and on key replacement in `people add`; the
   `check` warning for unknown people; `people.md`, `commands.md`, `configuration.md`, `agents.md`.

Tests across them: round trip, stale file, wrong code, agent refusal, existing key and `key_cmd`
refusal, command source with a matching and a mismatching key, cleanup on removal, a layout without
`secrets/recovery/`.
