---
description: Read before designing multi-device, recovery, login, or new-machine onboarding features.
---
The user's main goal for multi-device support is portability: set up a new computer and get access
without being on a computer that already holds the personal key, and without a teammate's help.

Why: stated by the user (2026-12) when reviewing a proposal that leaned toward per-device keys,
passkeys, and MCP. Per-device revocation and passkeys were references, not requirements.

How to apply: prefer designs where onboarding a new machine needs no repo change or push (e.g. the
existing personal key carried in a passphrase/recovery-code encrypted form or via key_cmd), over
per-device SOPS recipients. Keep the no-mandatory-infrastructure and post-quantum key constraints.
