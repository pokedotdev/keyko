---
description: Read before changing agent mode, agent approvals, keyko mcp, or how agents get access.
---
Agent approvals (design in `docs/proposals/agent-approvals.md`) must be standard and easy to manage
with any agent, and ship in a 0.6.x release, not a higher version.

Why: the user asked for both (2026-12), and replaced "allow for 15 minutes" with "allow for this
session". Approving from a phone was not asked for; without a desktop the request is refused.

The user also wants little friction: agents run frontier models with auto modes that judge safety.

How to apply: leave allowed levels to the agent's own mode, and open keyko's window (opt-in, no
background service) only for the other levels. Prefer the agent's standard permission rules over
keyko options: the user chose them over a keyko bypass flag, which is deferred, not rejected.
