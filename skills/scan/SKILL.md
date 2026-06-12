---
name: scan
description: Use when the user wants a static security review — "scan for vulnerabilities", "security scan", "audit this codebase", "check for security issues", "/sec:scan". Runs scanners and category hunters in parallel, merges + verifies + scores findings, and produces an HTML report. Optional single category and --diff scope.
argument-hint: "[category] [--diff]"
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first. You are the ORCHESTRATOR — you plan, dispatch, merge, verify, score, report. You never hand-analyze files yourself when a hunter can.

If config is NOT_CONFIGURED: stop and suggest `/sec:init`. (Exception: run with sensible defaults if the user insists — detect the stack inline with `detect-stack.mjs` and scan the cwd.)

## 1. Pre-flight

- `BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh)` — note any tools that failed (coverage gaps).
- Parse `$ARGUMENTS`: an optional category (`injection|auth|crypto|exposure|config|secrets|deps`) limits the run to that hunter/scanner; `--diff` scopes to changed files (`git diff --name-only` + branch base) for both scanners and hunters.
- `RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`; `RUN_DIR=security/runs/$RUN_ID`; `mkdir -p $RUN_DIR/raw`.
- Write `$RUN_DIR/run.json`: `{ runId, target: "<repo path>", startedAt: <ISO>, mode: "<full|diff>", scope, coverage: { scanned: [], skipped: [] } }`.

## 2. Run scanners (deterministic, parallel Bash)

For each applicable tool (skip those whose binary failed; record in coverage.skipped). Run to a temp file, then normalize:
- **opengrep:** `"$BIN/opengrep" scan --config auto --sarif -o $RUN_DIR/raw/opengrep.sarif <scope>` → `node ${CLAUDE_PLUGIN_ROOT}/scripts/run-scanner.mjs opengrep $RUN_DIR/raw/opengrep.sarif $RUN_DIR $RUN_ID`. (opengrep needs a ruleset; `--config auto` pulls the registry pack and requires network — if it fails (offline / TLS-intercepted network), that's a coverage gap, and the category hunters remain the primary detector for code-level flaws. A bundled offline ruleset is a Phase-2 follow-up.)
- **gitleaks:** (only on a full run or `secrets` category) `"$BIN/gitleaks" detect --no-git -f sarif -r $RUN_DIR/raw/gitleaks.sarif <scope>` → `run-scanner.mjs gitleaks ...` (exits non-zero when secrets are found — expected)
- **trivy config:** (if IaC/Docker detected) `"$BIN/trivy" config --cache-dir ${CLAUDE_PLUGIN_DATA}/cache --format sarif -o $RUN_DIR/raw/trivy.sarif .` → `run-scanner.mjs trivy ...`
- **osv-scanner:** (deps; usually via /sec:deps, included on a full run) `"$BIN/osv-scanner" scan source --format sarif --output $RUN_DIR/raw/osv.sarif -r .` → `run-scanner.mjs osv ...` (v2 needs the `scan source` subcommand + `--output`; a committed lockfile is required)
Each `run-scanner.mjs` call writes `raw/<tool>.json`. A non-zero scanner exit with no output = coverage gap, not a stop.

## 3. Dispatch hunters — ALL in ONE message (parallel)

One Agent call per in-scope category hunter (`sec:injection-hunter`, `sec:auth-hunter`, `sec:crypto-hunter`, `sec:exposure-hunter`, `sec:config-hunter`). Dispatch prompt (fill every placeholder):

```
Hunt <category> vulnerabilities. Parameters:
- RUN_DIR: <abs path to $RUN_DIR>
- RUN_ID: <RUN_ID>
- WORKER_ID: agent-<category>
- SCOPE: <full repo minus ignorePaths | the --diff file list>
- EXCLUSIONS: ${CLAUDE_PLUGIN_ROOT}/data/exclusions.md
- FP_RULES: security/fp-rules.md
Follow your agent instructions for method and output contract.
```

## 4. Merge (evidence rule enforced here)

`node ${CLAUDE_PLUGIN_ROOT}/scripts/findings.mjs merge $RUN_DIR` — report dropped counts honestly.

## 5. Verify (precision tier)

Read `$RUN_DIR/findings.json`. For each finding whose `source` starts with `agent-` AND `verified` is false, dispatch a `sec:verifier` (batch them in parallel, ≤8 at a time). Splice each returned JSON verdict back into the finding's `verification` field; set `verified` true for `confirmed`/`downgraded`, apply corrected severity, and set the finding's `confidence`. Findings with verdict `rejected` or post-verification confidence < 0.8 stay in `findings.json` but are flagged for the appendix (the renderer drops `rejected`). Write `findings.json` back.

## 6. Enrich + score

- `node ${CLAUDE_PLUGIN_ROOT}/scripts/enrich.mjs enrich $RUN_DIR`
- `node ${CLAUDE_PLUGIN_ROOT}/scripts/score.mjs score $RUN_DIR`

## 7. Report + summary

- `node ${CLAUDE_PLUGIN_ROOT}/scripts/render-report.mjs $RUN_DIR` then `open $RUN_DIR/report.html`.
- Final message: findings table (bucket · severity · cwe · title · file:line · verified), coverage (tools run / skipped, hunters run), dropped count, report path. Offer `/sec:fix` (Phase 3) when it exists; for now suggest reviewing the report.
