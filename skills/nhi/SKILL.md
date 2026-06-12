---
name: nhi
description: Use when the user wants a Non-Human-Identity review — "audit our service accounts", "find stale credentials", "NHI security", "check our machine identities", "secret sprawl", "/sec:nhi". Inventories NHIs from code/IaC/CI, scores posture against the OWASP NHI Top 10, attributes ownership from git, and (with --cloud) reads cloud/SaaS APIs read-only for stale/idle/orphaned identities. Outputs an NHI Top 10 scorecard.
argument-hint: "[--cloud] [--diff]"
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first. You are the ORCHESTRATOR.

## 1. Set up the run

`RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`; `RUN_DIR=security/runs/$RUN_ID`; `mkdir -p $RUN_DIR/raw`; write `run.json` (`mode: nhi`).

## 2. Static inventory + posture (always)

- Deterministic: for each IaC file (`*.tf`, CloudFormation, K8s/Helm) run `node ${CLAUDE_PLUGIN_ROOT}/scripts/nhi-inventory.mjs <file> iac $RUN_ID`; for each CI file (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`) run it with `ci`. Collect each tool's findings into `$RUN_DIR/raw/nhi-inventory.json` (concatenate the arrays).
- Judgment: dispatch `sec:nhi-hunter` (SCOPE = repo IaC/CI/config minus ignorePaths) for posture + ownership-from-git. `--diff` scopes to changed files.

## 3. Cloud discovery (only with --cloud)

Gate: require `authorization.cloud.enabled === true`. For the target account, check it is on `authorization.cloud.allowedAccounts` (use `authz`-style checking). If not enabled/allowed ⇒ skip cloud with a clear note (never call a cloud API without it). If enabled: dispatch `sec:cloud-nhi-prober` with `ALLOWED_ACCOUNTS` and the authenticated providers; it runs read-only sweeps and writes `raw/cloud-nhi.json`.

## 4. Pipeline (reuse Phase 1)

`findings.mjs merge` → verify (one `sec:verifier` per `agent-nhi` finding; `nhi-inventory` and `cloud-nhi` carry machine evidence → trusted-verified skip) → `enrich.mjs enrich` (adds NHI Top 10 codes) → `score.mjs score` (age/staleness multiplier) → `render-report.mjs` (renders the NHI scorecard).

## 5. Summary

Print the OWASP NHI Top 10 scorecard (NHI1–NHI10: count + worst severity), the top stale/over-privileged identities, ownership coverage, report path. Offer `/sec:rotate <secret>` for any secret needing rotation and `/sec:fix` for fixable posture issues.
