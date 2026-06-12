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
4. **Authorization (only if `--with-cloud` or the user wants dynamic/cloud later).** Explain that static code scanning needs no authorization, but live-app testing (Phase 2) and cloud reads (Phase 4) do. If they want to pre-record it, capture an `authorization` block (allowed origins/accounts, read-only). Otherwise leave `authorization: null`.
5. **Scaffold (confirm first).** Show the exact `security/sec.config.json` (from the template, tokens filled with detection results) and `security/.gitignore` (from `templates/security/gitignore`). On confirmation ONLY: create `security/`, write `sec.config.json`, copy `fp-rules.md` and `.gitignore`. Never overwrite an existing file without a diff + approval.
6. **Wrap up.** Suggest committing `security/` (minus `runs/`), then `/sec:scan` for a first run.
