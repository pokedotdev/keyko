# keyko

Encrypted secrets in git, shared with your team. Built on [SOPS](https://github.com/getsops/sops) and [age](https://age-encryption.org).

```bash
pnpm add -D @pokedotdev/keyko

pnpm exec keyko init                      # start a project
pnpm exec keyko set dev DATABASE_URL      # ask for the value and encrypt it
pnpm exec keyko run dev -- pnpm dev       # run a command with the values
```

In Cloudflare Pages, use this build command. `auto` picks the file for the branch; in Netlify, Vercel and others, [name the file](https://github.com/pokedotdev/keyko/blob/main/docs/machines.md#cloudflare-pages-netlify-vercel) instead:

```bash
pnpm exec keyko run auto --optional -- npm run build
```

It works on Linux and macOS, on x64 and arm64, and has no install scripts. If you don't have `sops` 3.12 or later, keyko downloads a pinned version and verifies its checksum.

**[Read the documentation](https://github.com/pokedotdev/keyko#readme)**
