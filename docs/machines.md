# Machines: CI and build platforms

Machines cannot log in to the tailnet or keep a person's key, so each keeps its own age key:

1. Create it: `keyko keygen --out <file>`.
2. Add its public key under `[machines]`, and its name to the `machines = [...]` of the `[[files]]` rules it may open.
3. Run `keyko rekey`.
4. Set the file's last line as the machine's `SOPS_AGE_KEY` secret, then delete the file.

## GitHub Actions

```yaml
- run: keyko run production/api -- ./deploy.sh
  env:
    SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}
```

## Build platforms

A build platform that installs JavaScript dependencies first (Cloudflare Pages, Netlify, Vercel, ...), with `keyko` in `devDependencies`:

```bash
pnpm exec keyko run auto --optional -- npm run build
```

Without npm, use the pinned release:

```bash
scripts/install-keyko.sh 0.5.0 <sha256> .cache/keyko && .cache/keyko run auto --optional -- npm run build
```

`auto` reads the branch from `CF_PAGES_BRANCH` or GitHub Actions; elsewhere, name the file (`run preview/web`). With `--optional`, an environment that has no file yet builds with the platform's own variables.

## Checking in CI

`check` needs no key, so CI can run `keyko check` (or `keyko check --strict` to fail if any legacy X25519 key remains) on every change to `secrets/`.

## Scheduled security audits

Keep push/PR checks fast and offline with `keyko check`, and run `keyko audit` on a weekly schedule to catch new OSV.dev advisories, outdated `keyko`/`sops` releases, and aged keys without blocking daily deploys:

```yaml
on:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: pnpm/action-setup@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 24
          cache: pnpm
      - run: pnpm install --frozen-lockfile
      - run: pnpm exec keyko audit
      # Without npm, install a pinned release instead:
      # - run: scripts/install-keyko.sh <version> <sha256> .cache/keyko && .cache/keyko audit
```

Add `--strict` if you want upstream `sops`/`age` advisories, available updates, or `max_age_days` warnings to fail the workflow; silence inapplicable upstream IDs with `ignore_advisories` in `secrets/config.toml`.
