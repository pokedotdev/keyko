# Proposal: portable personal key (recovery codes)

Status: draft, for discussion. Nothing here is implemented.

## Goal

Set up a new machine and open your levels **without access to a machine that already holds your
key and without a teammate's help**, and without a server, Tailscale, or a specific vendor.

Today a new machine needs one of:

- a copy of `~/.config/keyko/key.txt` from another machine;
- `key_cmd` pointing at a password manager you already set up;
- `keyko join` + a maintainer running `keyko people add <you> <new key>` (re-encrypts files, commit,
  push).

Only `key_cmd` meets the goal, and only for people who already use a password manager CLI.

## Idea

Your personal key travels with the repository, encrypted with a **recovery code**: a random,
high-entropy code Keyko generates and you store (password manager, paper). On a new machine,
`keyko join` asks for it and restores the same key.

- The encrypted files in `secrets/` do not change: no `updatekeys`, no rotation, no commit to add a
  machine.
- It reuses what Keyko already has: the personal key (one per person, every project) and age
  scrypt encryption (`keyko keygen --lock`, `keyko_core::encrypt_passphrase`).
- The post-quantum hybrid key is preserved: scrypt is symmetric.
- The file is a standard armored age file: `age -d` with the code opens it without Keyko.

## User experience

One-time, on a machine that has your key:

```text
$ keyko recovery setup
Your recovery code (shown once; store it in your password manager or on paper):

  KEYKO-RECOVERY-7K3M-Q9XW-2HDF-8RTA-VN4C-J6PB-Y

It restores your key on a new machine with: keyko join
✓ Wrote .recovery/alice.age, committed and pushed
```

On any new machine:

```text
$ git clone git@github.com:acme/storefront.git && cd storefront
$ keyko join
Invite or recovery code (hidden): ****
✓ Restored your key as alice (levels: dev, staging)
✓ Saved to ~/.config/keyko/key.txt
```

`join` already asks for a hidden invite code. It tells the two apart by prefix (`KEYKO-INVITE-` /
`KEYKO-RECOVERY-`), so there is one command to learn. Since the personal key is the same for every
project, restoring it in one repository restores access to all of them.

When a command fails because no personal key exists and `.recovery/<you>.age` is present, the error
says: `run keyko join and enter your recovery code`.

## Commands

| Command | What it does |
|---|---|
| `keyko recovery setup` | Generate a code, write `.recovery/<you>.age`, commit and push (`--no-push`). Asks whether to reuse a code you already have from another project, so one code covers all of them. |
| `keyko join` | On a new machine: accepts a recovery code and restores the key (see below). |
| `keyko recovery verify` | Ask for the code and confirm it opens your file and matches your key in `[people]`. Writes nothing. |
| `keyko recovery rotate` | New code, new file. See the limits below: this does not revoke the old code. |
| `keyko recovery remove` | Delete your file (same limits). |
| `keyko recovery` | Status: who has a recovery file, and whether yours is present. |

### Restore steps (`keyko join` with a recovery code)

1. Resolve the person: git `user.name`, else ask among the people that have a `.recovery/` file.
2. Decrypt `.recovery/<person>.age` with the code.
3. Check that its public key equals `[people].<person>.key`. Otherwise fail with "the recovery file
   is stale; set it up again from a machine with your current key".
4. Write `~/.config/keyko/key.txt` (0600). Refuse when a different key is already there or
   `key_cmd` is set (`--force` to replace). Offer `--lock` to protect it with a local passphrase.
5. No change to the repository.

## Format and location

- `.recovery/<person>.age` at the repository root: the personal key file (the same text as
  `key.txt`) encrypted with age scrypt, ASCII-armored.
- **Not under `secrets/`**: `keyko check` in current releases reports any non-`.env` file there as
  an error and any directory as an unmapped environment. The pre-commit hook would then block
  teammates who have not upgraded.
- No change to `secrets/config.toml`: `deny_unknown_fields` would make older clients reject the
  whole config.
- Code: 128 random bits, Crockford base32, grouped for typing, with a `KEYKO-RECOVERY-` prefix.
  Case and dashes are ignored on input.

## Security model

- **The code is equivalent to your personal key, for every project.** Store it as such.
- **The encrypted file is visible to everyone who can read the repository** (teammates, and the
  public for public repositories), who can try to guess the code offline. That is why the code is
  generated with 128 bits of entropy and user-chosen passphrases are not accepted.
- **Git history keeps old files.** Rotating or removing the code does not revoke an old one: the
  old file in history still opens with it. A leaked code is handled like a leaked key: new
  personal key (`keyko keygen` + `keyko people add <you> <new key>` in each project), which also
  makes every recovery file for the old key useless, then rotate the values it could read.
- **Coding agents.** `recovery setup`, `recovery rotate` and restoring through `join` refuse to
  run in agent mode, so a code is never printed into or read from an agent transcript.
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
- **Hardware keys (age plugins for YubiKey, Secure Enclave, TPM).** Good second factor later, but
  current plugins use classical keys, a regression from `age1pq1` under `require_pq`.
- **`key_cmd` with a password manager.** Already works. `keyko join` could later offer to configure
  it as an alternative to a recovery code.

## Implementation outline

1. Core: code generation and parsing (`KEYKO-RECOVERY-`), reusing `encrypt_passphrase` and
   `decrypt_passphrase`.
2. CLI: `recovery` subcommands; recovery codes in `join`; agent-mode guards.
3. Lifecycle: cleanup in `people remove` and key replacement in `people add`; `check` warning;
   hint when no personal key is found.
4. Docs: `people.md` ("A new machine"), `commands.md`, `agents.md`.
5. Tests: round trip, stale file, wrong code, agent refusal, existing key and `key_cmd` refusal,
   cleanup on removal.

## Open questions

1. Location: `.recovery/` at the root, or under `secrets/` with a minimum-version bump?
2. Should `recovery setup` commit and push like `people invite`, or only write the file?
3. Should restoring on a new machine also offer `key_cmd` setup (1Password, Bitwarden) in the same
   flow?
