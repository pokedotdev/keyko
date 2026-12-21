---
description: Read before renaming or naming anything about recovery codes, secrets/recovery/, or keyko recovery.
---
The portable personal key feature is named "recovery" (command `keyko recovery`, `KEYKO-RECOVERY-`
codes, `secrets/recovery/`). The user confirmed it in 2026-12 after weighing alternatives.

Why: familiar term that signals the code must be guarded like a private key, and
`secrets/recovery/` was already reserved in 0.5.3 (renaming needs another patch release).

How to apply: keep the name; present it in `keyko join` as the normal way to set up a new machine,
not an emergency path, and keep docs distinct from the project's `break_glass` key.
