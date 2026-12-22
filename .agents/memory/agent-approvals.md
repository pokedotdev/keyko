---
description: Read before changing agent mode, agent approvals, keyko mcp, or how agents get access.
---
Agent approvals (design in `docs/proposals/agent-approvals.md`) must be standard and easy to manage
with any agent, and ship in a 0.6.x release, not a higher version.

Why: the user asked for both (2026-12), and replaced "allow for 15 minutes" with "allow for this
session". Approving from a phone was not asked for; without a desktop the request is refused.

The user also wants little friction: agents run frontier models with auto modes that judge safety.

The question must appear in the agent's own interface: the user rejected a desktop window ("no quiero
contaminar la interfaz del sistema") and uses agents through T3 Code on the web, possibly from another
computer.

How to apply: leave allowed levels to the agent's own mode, and ask only for the others, through
`keyko mcp`, with as few steps as possible. Prefer the agent's standard permission rules over
keyko options: the user chose them over a keyko bypass flag, which is deferred, not rejected.

Seen with real agents (2026-12): Antigravity 1.6.2 loads MCP tools lazily, and often uses the terminal
unless the user says "use keyko's MCP tools". Its card shows the plan only with Ctrl+O.
