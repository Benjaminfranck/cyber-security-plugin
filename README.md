# sec — a Claude Code security-review plugin

Scanner-grounded, agent-augmented security review — reusable across projects. Install once; onboard any project with `/sec:init`, then point it at your code or a running app for a prioritized, evidence-backed security review with verified fixes. Defensive posture only.

- **Design spec:** `docs/superpowers/specs/2026-06-12-sec-framework-design.md`
- **Educational guide (how it all works under the hood):** `docs/GUIDE.md`
- **Implementation plans:** `docs/superpowers/plans/2026-06-12-sec-phase-{1,2,3,4}.md`

## Commands

| Command | What it does |
|---|---|
| `/sec:init` | Detect stack, record scope/authorization, scaffold `security/` + `sec.config.json`, install scanners into the plugin data dir |
| `/sec:scan [category] [--diff]` | Static sweep — scanners ∥ category hunters → merge → verify → score → HTML report |
| `/sec:secrets` | gitleaks (working tree + git history) → TruffleHog live-verification escalation |
| `/sec:deps` | OSV-Scanner (all lockfiles) + Trivy cross-check → EPSS/KEV enrichment |
| `/sec:dynamic [url]` | Authorized live-app testing — security headers, TLS, exposed endpoints, nuclei, + a Playwright prober (IDOR, injection reflection). Behind a hard authorization gate |
| `/sec:threat-model` | STRIDE threat model of the app → `security/threat-model.md` + hunter focus areas |
| `/sec:nhi [--cloud]` | Non-Human-Identity review — inventory from code/IaC/CI, OWASP NHI Top 10 posture, ownership-from-git, opt-in read-only cloud discovery; renders an NHI Top 10 scorecard |
| `/sec:agents` | AI-agent & MCP identity posture — standing credentials, unscoped tool access, destructive tools without human-in-the-loop |
| `/sec:rotate <secret>` | Read-only rotation planner — finds every consumer, ranks blast radius, emits a staged zero-downtime plan (never rotates) |
| `/sec:fix [run-id]` | Triage gate → autonomous fix + re-verify loop; pauses for auth/crypto patches and never weakens a control |
| `/sec:full [--no-fix]` | Chains every producer into one merged, verified, scored report, then the fix loop |
| `/sec:status` | Read-only digest — open findings by priority bucket, tallies, suggested next action |

## How it works

- **Scanner-grounded hybrid.** Deterministic single-binary scanners (Opengrep, gitleaks, TruffleHog, OSV-Scanner, Trivy, nuclei, testssl.sh) provide a recall floor with machine evidence; parallel agent *hunters* (injection, auth, crypto, exposure, config, NHI, agent-identity) catch the logic flaws scanners miss; a per-finding **adversarial verifier** kills false positives before they reach the report.
- **Findings schema + evidence rule** (`skills/sec-core`): every producer emits one shape; every consumer reads it. A finding without concrete evidence (code reference / scanner fingerprint / request-response / screenshot) is discarded at merge — the main defense against hallucinated vulnerabilities.
- **Prioritization:** CWE-keyed, OWASP-2025 / NHI-Top-10 labeled, scored by `CVSS × EPSS × reachability` with a KEV override (and an age/staleness multiplier for NHI), bucketed P0–P3.
- **Safety:** static analysis is read-only; live testing and cloud reads require an explicit authorization block enforced in code; the fixer never weakens a control and pauses on auth/crypto changes; `/sec:rotate` only plans. Third-party scanners install into `${CLAUDE_PLUGIN_DATA}` — host projects stay clean.

## Dev

- `npm test` — 94 unit/integration tests (schema, scoring, enrichment, adapters vs recorded outputs, report renderer, authz gate, header checker, NHI inventory/rotation/cloud, fixture recall/FP benchmark)
- `claude --plugin-dir .` — try locally
- `fixtures/vuln-app/` — a planted-vulnerability app (static + runtime + NHI) with `VULNS.md` ground truth; the benchmark measures per-category recall and the verifier's false-positive-kill rate.

## Status

All four build phases complete and validated end-to-end against the fixture: static core (recall 1.0, 0 FP), dynamic + threat-model, fix loop + pipeline, and the NHI / agentic-identity extension.
