---
description: Read before changing keyko import, its plan, or how agents migrate .env files to keyko.
---
Agents plan the migration of a project's `.env` files, because every project orders them differently;
keyko moves the values and never shows one.

Why: the user decided it (2026-12). The plan must never be written to disk, so it comes on stdin or as
a tool parameter. The agent should detect everything by itself and avoid questions: it asks only when a
mistake would give access to more people or lose a value, all at once and with a recommendation. The
user always approves the import, since that decides which level each secret goes to: `keyko mcp` asks
for every one, also for `dev`, and never remembers the yes.

How to apply: put project judgment in the agent skill, and guarantees in keyko (no values shown, no name
lost, nothing replaced or guessed, all or nothing).
