# People

Everyone has one personal key and uses it in all their projects. `[people]` in `secrets/config.toml` lists each person's public key and the levels they can open:

```toml
[people]
alice = { key = "age1pq1...", levels = ["dev", "preview", "production"] }
bob = { key = "age1pq1...", levels = ["dev"] }
```

- [Add someone](#add-someone)
- [Change or remove access](#change-or-remove-access)
- [Set up a new machine](#set-up-a-new-machine)
- [Your key](#your-key)

## Add someone

### With an invite

```bash
keyko people invite bob     # you: adds bob, commits and pushes secrets/, prints a code
keyko join                  # bob, in a clone: pastes the code
```

`join` creates Bob's own key if there is none, re-encrypts Bob's files for it, then commits and pushes. After that, the code no longer works.

- **Send the code privately.** Until Bob uses it, anyone who has it can open the levels it gives.
- An invite gives `dev`. For other levels, use Bob's public key instead, or pass `--levels` with `--any-level`.
- `keyko people` shows who has not joined yet. `keyko people remove bob` cancels an invite.
- Commit any changes in `secrets/` first: both commands refuse to run otherwise.
- With `--no-push`, or if the push fails, the commit stays on your machine. Push it or open a pull request.

### With their public key

This way, nothing secret is sent.

```bash
keyko join                                      # bob: chooses "New key"
keyko people add bob age1pq1... --levels dev    # you: run the command that bob sends you
```

`join` creates Bob's key and prints the `people add` command for you. Commit and push `secrets/`. Bob then runs `git pull`, and `keyko whoami` shows the new levels.

## Change or remove access

```bash
keyko people                                 # who can open what
keyko people add bob --levels production     # give another level
keyko people remove bob --levels production  # take a level away
keyko people remove bob                      # remove everything
```

Commit and push `secrets/` after each change. Others get it with `git pull`.

- You can only change levels that you can open yourself.
- You cannot remove the last person who can open a level.
- **After removing someone, rotate the values keyko lists.** They can still read the old versions in git history.
- Removing someone, or replacing their key, also deletes their recovery file.

## Set up a new machine

### With a recovery code

Do this once, on a machine that has your key:

```bash
keyko recovery setup
```

It encrypts your key into `secrets/recovery/<you>.age`, commits and pushes it, and prints a recovery code. The code is shown only once. Keep it in your password manager or on paper.

On the new machine:

```bash
git clone <repository> && cd <repository>
keyko join                  # paste the recovery code
```

**The code opens your key, so it opens everything you can, in every project.** You can use the same code in all your projects.

| Command | What it does |
| --- | --- |
| `keyko recovery` | Shows who has a recovery file. |
| `keyko recovery verify` | Checks that your code works. Changes nothing. |
| `keyko recovery rotate` | Replaces your code. The old one still opens the old file in git history, so if it leaked, [replace your key](#replace-your-key). |
| `keyko recovery remove` | Deletes your recovery file. |

### With a password manager

If a command can print your key, keyko can use it:

```bash
keyko join                                                        # choose "Password manager or other command"
keyko join --key-cmd 'op read op://Private/keyko/private-key'     # or give the command
```

keyko runs it once, checks that the key is yours, and saves the command in your [personal settings](configuration.md#personal-settings). It suggests commands for 1Password, Bitwarden, pass, macOS Keychain and Secret Service, and any other command works too.

### Without either

Copy `~/.config/keyko/key.txt` from your other machine. If you can't, replace your key.

### Replace your key

Run `keyko join` on the new machine and send the `people add` command it prints to a teammate. That replaces your old key. If the old key may have leaked, also rotate the values keyko lists.

## Your key

Your key is in `~/.config/keyko/key.txt`. `keyko init` and `keyko join` create it if you have none.

- Never share it or commit it.
- Keep a way to get it back: a recovery code, a password manager or a backup.
- To use another file, set `KEYKO_KEY_FILE`.

### Lock it with a passphrase

```bash
keyko keygen --lock         # encrypts key.txt with a passphrase
keyko keygen --unlock       # removes the passphrase
```

keyko then asks for the passphrase when it needs your key. In scripts, set `KEYKO_PASSPHRASE`. The locked file is a standard age file, so `age -d` opens it too.
