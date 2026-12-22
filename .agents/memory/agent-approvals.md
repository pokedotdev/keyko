---
description: Read before changing agent mode, agent approvals, keyko mcp, or how agents get access.
---
Agent approvals (design in `docs/proposals/agent-approvals.md`) must be standard and easy to manage
with any agent, and ship in a 0.6.x release, not a higher version.

Why: the user asked for both (2026-12), and replaced "allow for 15 minutes" with "allow for this
session". Approving from a phone was not asked for; without a desktop the request is refused.

How to apply: keyko owns the approval window instead of relying on each agent's own prompts, stays
opt-in, and needs no background service. MCP servers run outside the agent's sandbox (seen in Codex
and Antigravity), so no MCP tool may run a command without asking.
