---
name: full
description: Use when the user wants the complete security review in one shot — "full security scan", "run everything", "complete security audit", "/sec:full". Chains static scan + secrets + deps + (dynamic if authorized) + threat-model into ONE merged, verified, scored report, then offers the fix loop.
argument-hint: "[--no-fix] [--no-dynamic]"
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first. NOT_CONFIGURED ⇒ suggest `/sec:init`. You are the ORCHESTRATOR for one combined run.

## 1. One run dir for everything

`RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`; `RUN_DIR=security/runs/$RUN_ID`; `mkdir -p $RUN_DIR/raw`; write `run.json` (`mode: full`). `BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh)`.

## 2. Producers in parallel (independent work)

Run these and write each producer's output into the SAME `$RUN_DIR/raw/`:
- **Static scanners** (opengrep/gitleaks/trivy/osv) — as in `/sec:scan` §2.
- **Category hunters** (all 5) — dispatch in one parallel message, as in `/sec:scan` §3.
- **Deps** — osv + trivy fs, as in `/sec:deps`.
- **Dynamic** (only if `authorization.allowedOrigins` is non-empty AND not `--no-dynamic`): run the `/sec:dynamic` producers (headers/testssl/nuclei + dynamic-prober) against the authorized target, writing into the same `raw/`. No authorization ⇒ skip dynamic, note it as a coverage gap.
- **Threat model** — dispatch `sec:threat-modeler` to write `security/threat-model.md`; feed its focus areas to the hunters' dispatch prompts.

Record every producer that ran or was skipped in `run.json.coverage`.

## 3. One pipeline

`findings.mjs merge $RUN_DIR` → verify (one `sec:verifier` per agent/dynamic finding; trusted-verified skip) → `enrich.mjs enrich` → `score.mjs score` → `render-report.mjs`. `"$PWCLI" close-all` if dynamic ran.

## 4. Report + fix

- `open $RUN_DIR/report.html`. Print the digest (`node ${CLAUDE_PLUGIN_ROOT}/scripts/status.mjs $RUN_DIR`).
- Unless `--no-fix`: hand off to the `/sec:fix` flow on this run (triage gate → autonomous loop). With `--no-fix`: stop after the report and suggest `/sec:fix <RUN_ID>` when ready.

Final message: the digest (counts by bucket), coverage (producers run/skipped), report path.
