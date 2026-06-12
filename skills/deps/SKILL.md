---
name: deps
description: Use when the user wants a dependency / supply-chain audit — "audit dependencies", "check for vulnerable packages", "any CVEs in our deps?", "supply chain scan", "/sec:deps". Runs OSV-Scanner over all lockfiles plus a Trivy cross-check, enriches with EPSS/KEV, and ranks by priority.
argument-hint: ""
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first.

## Steps

1. `BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh osv trivy)`.
2. `RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`; `RUN_DIR=security/runs/$RUN_ID`; `mkdir -p $RUN_DIR/raw`; write `run.json`. If the stack has no lockfiles (from config), tell the user to commit a lockfile (OSV only sees what's locked) and stop.
3. **OSV-Scanner (all lockfiles):** `"$BIN/osv-scanner" scan source --format sarif --output $RUN_DIR/raw/osv.sarif -r .` → `node ${CLAUDE_PLUGIN_ROOT}/scripts/run-scanner.mjs osv $RUN_DIR/raw/osv.sarif $RUN_DIR $RUN_ID`. (OSV v2 requires the `scan source` subcommand and `--output`, NOT a bare `-o`; it scans committed lockfiles recursively — a `package.json` with no lockfile is "no source". It exits non-zero when vulns are found — expected; capture the SARIF regardless.)
4. **Trivy cross-check (filesystem vulns):** `"$BIN/trivy" fs --scanners vuln --format sarif -o $RUN_DIR/raw/trivy.sarif .` → `run-scanner.mjs trivy ...` (dedup with OSV happens at merge on CVE+file).
5. **Reachability heuristic (cheap):** for the top findings, mark `scores.reachability`: a dependency imported directly in first-party source → `reachable`; only transitive → `conditionally_reachable`; not found imported → `unknown`. Use `grep -r "<pkg>"` over source. Write the values into `findings.json` before scoring.
6. **Merge → enrich (EPSS/KEV) → score → report:** `findings.mjs merge`, `enrich.mjs enrich`, `score.mjs score`, `render-report.mjs`. CVE-backed findings now carry EPSS/KEV; KEV members float to P0.
7. **Summary:** table sorted by priority (bucket · CVE · package · fixed-version · EPSS · KEV). Call out KEV-listed CVEs as fix-now. Offer an SBOM (`"$BIN/trivy" fs --format cyclonedx -o security/sbom.json .`) if the user wants one.
