# Development

```bash
nix develop               # cargo, sops and age
cargo test                # all the tests
nix build .#keyko         # the CLI, with sops included; CI builds it too
```

The integration tests run the real binary in temporary git repositories, with temporary keys. They need `sops`: without it they are skipped, unless `KEYKO_REQUIRE_SOPS=1` is set, as in CI and `nix develop`.

## Where things are

| Folder | What it has |
| --- | --- |
| `crates/cli` | The `keyko` command |
| `crates/core` | Types and key helpers, published as `keyko-core` |
| `crates/server`, `deploy` | The experimental [key server](key-server.md) |
| `npm` | The npm packages |
| `skills` | The skill for coding agents |
| `docs/proposals` | The design of past features, and why |

## Release

1. Change the version in `Cargo.toml` (two places), then run `cargo update --workspace`.
2. Change it in the examples of `docs/`.
3. Commit, and wait for CI.
4. Tag it and push the tag:

   ```bash
   git tag -m "keyko 0.6.3" v0.6.3 && git push origin v0.6.3
   ```

[`release.yml`](../.github/workflows/release.yml) then builds the binaries and publishes them to GitHub, crates.io and npm. A published version cannot be replaced.

If a build is cancelled because GitHub had no macOS machine free, nothing was published. Run the failed jobs again: `gh run rerun <id> --failed`.

## Publishing permissions

crates.io and npm trust `release.yml` directly (Trusted Publishing), so releases need no token. This is only needed once for each package.

**crates.io** needs a token for the first version of a crate:

1. Save the token: `gh secret set CARGO_REGISTRY_TOKEN --repo pokedotdev/keyko`.
2. Publish the first version.
3. In the crate's **Settings > Trusted Publishing**, add owner `pokedotdev`, repository `keyko` and workflow `release.yml`.
4. Delete the token: `gh secret delete CARGO_REGISTRY_TOKEN --repo pokedotdev/keyko`.

**npm** needs the packages to exist first:

1. Run `npm login`, then `npm/bootstrap.sh`. It publishes empty 0.0.0 packages.
2. In each package's **Settings > Trusted Publisher**, choose GitHub Actions with owner `pokedotdev`, repository `keyko` and workflow `release.yml`, and allow `npm publish`.
3. Push the release tag within two days, or npm forgets that setting.
