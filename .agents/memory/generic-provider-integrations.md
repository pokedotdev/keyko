---
description: Read before integrating password managers or other external credential providers.
---
Integrations with password managers and similar providers must be generic: any command that prints
the key works, and vendor names (1Password, Bitwarden, pass, keychains) appear only as optional
presets that fill in that command.

Why: the user asked for it to be generic "if possible" (2026-12), consistent with the principle of
not forcing specific providers.

How to apply: build on `key_cmd`; never add a code path that only works with one vendor's CLI.
