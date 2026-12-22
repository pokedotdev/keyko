---
description: Read before writing docs, README, CLI help, package descriptions, or anything that mentions the key server.
---
Docs and other prose must be up to date, simple and easy to read. The key server (`keyko-server`,
`server`, `[levels]`, `keygen --level`, `rotate-level`) is experimental and must not be exposed: it is
documented only in `docs/key-server.md`, linked from `docs/development.md`.

Why: the user asked for both (2026-12). They call the key server "keyko serve"; there is no such command.

How to apply: present personal keys as the way to use keyko. Keep the key server out of the README,
the main guides, the agent skill, package descriptions, keywords and `--help` (its commands and
options are hidden, and still work). Put anything new about it in `docs/key-server.md`.
