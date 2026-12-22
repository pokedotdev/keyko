# Migrating

- [From plain SOPS and age](#from-plain-sops-and-age)
- [From tierkey](#from-tierkey)
- [To post-quantum keys](#to-post-quantum-keys)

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
