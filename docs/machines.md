# CI and builds

A machine that needs secrets, such as a CI runner, gets its own key.

## Create a key for a machine

1. Create the key:

   ```bash
   keyko keygen --out ci-key.txt
   ```

2. In `secrets/config.toml`, add the public key it prints under `[machines]`, and name the machine in the rules it needs:

   ```toml
   [machines]
   ci = "age1pq1..."

   [[files]]
   path = "production/*"
   level = "production"
   machines = ["ci"]
   ```

3. Run `keyko rekey`, then commit `secrets/`.
4. Save the last line of `ci-key.txt` as the secret `SOPS_AGE_KEY` in your CI or build platform. Then delete the file.

## GitHub Actions

```yaml
- run: keyko run production/api -- ./deploy.sh
  env:
    SOPS_AGE_KEY: ${{ secrets.SOPS_AGE_KEY }}
```

## Cloudflare Pages, Netlify, Vercel

With `@pokedotdev/keyko` in your `devDependencies`, use this build command in Cloudflare Pages:

```bash
pnpm exec keyko run auto --optional -- npm run build
```

- `auto` picks the file for the branch being built. It only knows the branch in Cloudflare Pages and GitHub Actions.
- **In Netlify, Vercel and others, name the file instead of `auto`**, for example `production/web` for production builds and `preview/web` for the rest. There, `auto` can pick the wrong file.
- `--optional` builds without keyko's values when that file does not exist.

### Without npm

Copy [`scripts/install.sh`](../scripts/install.sh) into your project. It downloads one version and checks it against the checksum you give it, which you can find in the release's `SHA256SUMS`:

```bash
scripts/install.sh 0.6.2 <sha256> .cache/keyko && .cache/keyko run auto --optional -- npm run build
```

## Check every change

`keyko check` makes sure that every file is encrypted for the right people. It needs no key and no network:

```yaml
- run: pnpm exec keyko check
```

Add `--strict` to also fail on old keys that are not post-quantum.

## Audit every week

`keyko audit` looks for known vulnerabilities, new versions and weak settings. It uses the network, so run it on a schedule:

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
```

Add `--strict` to fail on warnings too. To silence an advisory that does not affect you, add it to [`ignore_advisories`](configuration.md#project-settings).
