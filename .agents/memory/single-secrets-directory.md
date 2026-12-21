---
description: Read before adding new files or directories that Keyko writes into a project repository.
---
Keep everything Keyko writes to a project inside the single `secrets/` directory; do not add new
top-level directories (e.g. recovery files go in `secrets/recovery/`, not `.recovery/`).

Why: the user prefers one ordered directory and accepts a new structure inside it (2026-12).

How to apply: when a new file kind would trip older clients' `keyko check` (it errors on non-.env
files and on directories not in [[branches]]), plan a forward-compatible patch release first
instead of moving the files outside `secrets/`.
