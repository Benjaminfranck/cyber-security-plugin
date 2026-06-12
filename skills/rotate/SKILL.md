---
name: rotate
description: Use when the user wants to plan a secret/credential rotation safely — "how do I rotate this key?", "rotation plan for X", "what depends on this secret?", "blast radius of rotating Y", "/sec:rotate". Finds every consumer of a secret across repos/CI/vaults, ranks the blast radius, and emits a staged zero-downtime rotation plan. READ-ONLY — it never rotates the secret.
argument-hint: "<secret-name>"
---

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first.

## Steps

1. Require a secret name ($ARGUMENTS). None ⇒ ask which secret (by its env-var/config name, e.g. `STRIPE_KEY`).
2. Find consumers: `grep -rIl "<secretName>" . --exclude-dir=node_modules --exclude-dir=.git` to list candidate files (code, `.env`/config, CI workflow files, vault references). Pass them to the planner: `node ${CLAUDE_PLUGIN_ROOT}/scripts/nhi-rotate.mjs "<secretName>" <file1> <file2> ...`.
3. Present the plan: blast radius (consumer count), the consumer list, and the staged zero-downtime steps (issue new alongside old → roll to all consumers → verify → revoke old).
4. **Be explicit that this tool does NOT perform the rotation** — rotation is destructive and provider-specific. Hand the user the steps; offer to help with a specific provider's rotation command separately if they ask, but never execute a rotation here.
