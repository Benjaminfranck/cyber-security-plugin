---
name: init
description: Use when onboarding a project into the security framework — the user asks to "set up sec", "init security", "configure the security scanner here", or another sec skill reports NOT_CONFIGURED. Detects the stack, records scope/authorization, scaffolds security/ + sec.config.json, and installs scanners.
disable-model-invocation: true
argument-hint: "[--with-cloud]"
---

Current config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first.

If config exists above, you are RE-running init: load it, report what's configured, ask what to update — never wipe authorization or fp-rules.

## Steps

1. **Detect the stack.** `node ${CLAUDE_PLUGIN_ROOT}/scripts/detect-stack.mjs .` — show the user the result (languages, package manager, frameworks, IaC, lockfiles).
2. **Install scanners.** `BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh)` — report which installed and which failed (failures become coverage gaps, not blockers).
3. **Scope.** Confirm what to scan (default: repo minus `scan.ignorePaths`). Ask whether to add ignore paths.
4. **Authorization (for dynamic testing — offer this actively).** Make clear: static scanning needs no authorization. Only `/sec:dynamic` (live-app testing) does. If the user runs `/sec:init --with-cloud` OR answers yes to "will you test a running app?", actively offer to record the authorization block now. Capture: `allowedOrigins` (e.g. `http://localhost:3000`, staging URL), an optional `prohibitedPaths` list, `grantedBy: "user"`, `grantedAt: <today>`, a `scopeStatement` (a one-line "I own / am authorized to test this"), and credential ENV VAR NAMES only (never values) for two-role access-control testing (`credentials: { ROLE_A: "<ENV_VAR_NAME>", ROLE_B: "<ENV_VAR_NAME>" }`). Write these into the `authorization` block. An empty `allowedOrigins` still blocks all live probing — the user must add origins to enable `/sec:dynamic`.
5. **Scaffold (confirm first).** Show the exact `security/sec.config.json` (from the template, tokens filled with detection results) and `security/.gitignore` (from `templates/security/gitignore`). On confirmation ONLY: create `security/`, write `sec.config.json`, copy `fp-rules.md` and `.gitignore`. Never overwrite an existing file without a diff + approval.
6. **Wrap up.** Suggest committing `security/` (minus `runs/`), then `/sec:scan` for a first run.
