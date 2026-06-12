---
name: status
description: Use when the user wants a read-only security snapshot — "security status", "where do we stand?", "what's open?", "/sec:status". Shows the last run's findings by priority bucket, open/fixed/blocked tallies, installed tool versions, and the suggested next action. Never modifies anything.
argument-hint: "[run-id]"
---

Config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`
Runs: !`ls -1t security/runs 2>/dev/null | head -5 || echo "NO_RUNS"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first. This skill is READ-ONLY — never scan, fix, or write.

## Steps

1. NOT_CONFIGURED ⇒ tell the user to run `/sec:init`. NO_RUNS ⇒ tell them to run `/sec:scan` or `/sec:full`.
2. Resolve the run ($ARGUMENTS or latest) and print the digest: `node ${CLAUDE_PLUGIN_ROOT}/scripts/status.mjs security/runs` (auto-picks the latest run).
3. Render it for the user: total findings, a P0–P3 bucket table, open/fixed/blocked/needs-review counts, top categories, and the report path (`security/runs/<id>/report.html`).
4. End with the digest's `suggestedNext` line (e.g. "3 open P0/P1 findings — run /sec:fix").
