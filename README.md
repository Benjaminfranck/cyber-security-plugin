# sec — a Claude Code security-review plugin

Scanner-grounded security review, reusable across projects. Install once; onboard any project with `/sec:init`. Spec: `docs/superpowers/specs/2026-06-12-sec-framework-design.md`.

## Commands (Phase 1)

| Command | What it does |
|---|---|
| `/sec:init` | Detect stack, record scope/authorization, scaffold `security/` + `sec.config.json`, install scanners into the plugin data dir |
| `/sec:scan [category] [--diff]` | Full static sweep (scanners ∥ category hunters) → merge → verify → score → HTML report |
| `/sec:secrets` | gitleaks (working tree + git history) → TruffleHog live-verification escalation |
| `/sec:deps` | OSV-Scanner (all lockfiles) + Trivy cross-check → EPSS/KEV enrichment |

## How it works

- **Findings schema** (`skills/sec-core`): every producer — scanner adapter or agent hunter — emits the same shape; every consumer (verifier, scorer, report) reads it. The **evidence rule** discards any finding without a concrete code reference / scanner fingerprint before it can reach a report.
- **Verifier gate**: agent-claimed findings are adversarially re-checked before reporting; machine-proven scanner findings carry intrinsic evidence.
- **Tooling**: pinned single-binary scanners install into `${CLAUDE_PLUGIN_DATA}` — host projects stay clean.

## Dev

- `npm test` — unit/integration tests (schema, scoring, adapters vs recorded outputs, report renderer, fixture recall)
- `claude --plugin-dir .` — try locally
