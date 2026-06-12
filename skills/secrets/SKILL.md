---
name: secrets
description: Use when the user wants a secret/credential scan — "scan for secrets", "any leaked keys?", "check for hardcoded credentials", "secret scan", "/sec:secrets". Runs gitleaks over the working tree and full git history, then escalates candidates to TruffleHog live-verification.
argument-hint: "[--history]"
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first.

## Steps

1. `BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh gitleaks trufflehog)`.
2. `RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`; `RUN_DIR=security/runs/$RUN_ID`; `mkdir -p $RUN_DIR/raw`; write `run.json`.
3. **gitleaks — working tree:** `"$BIN/gitleaks" detect --no-git -f sarif -r $RUN_DIR/raw/gitleaks.sarif .` (it exits non-zero when it finds secrets — that's expected, capture the file). **History (default on, or with `--history`):** also `"$BIN/gitleaks" detect -f sarif -r $RUN_DIR/raw/gitleaks-history.sarif .` (scans git log). Normalize each: `node ${CLAUDE_PLUGIN_ROOT}/scripts/run-scanner.mjs gitleaks <file> $RUN_DIR $RUN_ID`.
4. **TruffleHog escalation (live verification):** `"$BIN/trufflehog" filesystem . --only-verified --json > $RUN_DIR/raw/trufflehog.ndjson` then `node ${CLAUDE_PLUGIN_ROOT}/scripts/run-scanner.mjs trufflehog $RUN_DIR/raw/trufflehog.ndjson $RUN_DIR $RUN_ID`. Verified secrets are auto-confirmed (critical) — they skip the verifier.
5. **Merge → score → report:** `findings.mjs merge`, `score.mjs score`, `render-report.mjs`. (No agent verifier needed — secret findings carry machine evidence; gitleaks-only unverified findings stay `high`.)
6. **Summary + urgent guidance:** list each secret (masked, file:line, verified?). For any **verified** secret: tell the user to **revoke and rotate it now**, then remove it from history (`git filter-repo`/BFG). Never print the raw secret. `"$BIN/trufflehog"` and gitleaks never store raw secrets in findings (the adapter masks them).
