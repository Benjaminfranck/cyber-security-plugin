---
name: fix
description: Use when the user wants security findings fixed — "fix the findings", "remediate the vulnerabilities", "work through the security report", "/sec:fix". Presents a prioritized fix plan (one triage gate), then autonomously fixes and re-verifies each finding, pausing for auth/crypto patches.
argument-hint: "[run-id] [--batch=P0|P1|...]"
---

Runs: !`ls -1t security/runs 2>/dev/null | head -5 || echo "NO_RUNS"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first. NO_RUNS ⇒ suggest `/sec:scan`.

## 1. Triage gate (the one approval)

- Resolve the run dir ($ARGUMENTS run-id or latest under `security/runs`).
- `node ${CLAUDE_PLUGIN_ROOT}/scripts/fix-plan.mjs <runDir> [--batch=<bucket>]` → the candidates (verified/trusted + open, priority-ordered) and the excluded list.
- Present the triage table: priority · bucket · severity · cwe · title · location · **needsReview** (auth/crypto). Note excluded findings (unverified/low-confidence are not auto-fixed). Get ONE approval: fix all candidates, or a batch (`--batch=P0`), or a hand-picked subset. Zero candidates ⇒ say so, done.

## 2. Autonomous fix loop (after approval — do not re-ask per finding)

`BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh)`. For each approved candidate, worst-priority first, dispatch a `sec:fixer` Agent:

```
Fix this finding. <full finding JSON>
- RUN_DIR: <abs> · PROJECT_ROOT: <repo> · BIN: <bin dir> · RUN_ID: <id>
Follow your agent instructions: minimal fix, re-verify with the original detector, never weaken a control.
```

Splice the returned JSON into the finding in `findings.json` (status, attempts, verifierNote, filesChanged). 
- **Pause points (stop the loop and surface to the user):** a finding returned `needs-review` (auth/crypto patch) — show the diff, get explicit OK before committing it; OR a finding `blocked` after 3 attempts — show the diagnosis. Continue the rest of the batch around a pause.
- A `fixer` that committed its own code change is fine; for `needs-review` patches you (orchestrator) commit only after the user confirms.

## 3. Wrap up

- Re-render: `node ${CLAUDE_PLUGIN_ROOT}/scripts/render-report.mjs <runDir>`.
- Final table: id · title · fixed/blocked/needs-review · attempts. Suggest re-running `/sec:scan` (or `/sec:dynamic`) to confirm the fixes hold and nothing regressed.
