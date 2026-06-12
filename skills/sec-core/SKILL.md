---
name: sec-core
description: Shared conventions for the sec plugin — findings schema, evidence rule, run directory layout, scanner/agent protocol, scoring, teardown. Loaded by other sec skills and agents; never invoked directly by users.
user-invocable: false
---

# sec plugin core conventions

## Tooling

- Binaries install into the plugin data dir: `BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh [tools...])`. Always call this before shelling out to a scanner; it is idempotent and prints the bin dir.
- A scanner that is missing or fails is a **coverage gap**, never a crash: record it in `run.json.coverage` and surface it in the summary. Never pretend a category was scanned when its tool failed.

## Run directory

Every run gets `security/runs/<RUN_ID>/` where `RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`:

- `run.json` — `{ runId, target, startedAt, mode, scope, coverage: { scanned: [...], skipped: [{tool, reason}] } }`
- `raw/<worker>.json` — each producer's findings array (scanner adapter output OR an agent hunter's findings)
- `findings.json` — merged + verified + scored findings (the single source of truth consumers read)
- `report.html`, `report.sarif` — rendered outputs

## Findings schema (every producer emits; every consumer reads)

See spec §4.3 for the full shape. The hard rules enforced by `scripts/findings.mjs`:
- `cwe` (CWE-NNN) required on every finding; `owasp` is derived by `enrich.mjs`, never hand-set.
- Exactly the right evidence per category (**evidence rule**): static → `location` + (`evidence.snippet` | `evidence.scannerRef`); secrets → `evidence.secretMasked` + `location`; agent findings additionally require `exploit_scenario`. Missing evidence ⇒ the finding is dropped at merge and never reaches the report.
- Producers must not set `verified`/`status` — merge forces `verified:false, status:open`.

## Pipeline (the canonical order)

1. **Scan** — run scanners (scripts) and hunters (agents) in parallel, each writing `raw/<worker>.json`. Scanner flow: shell the binary to a temp file → `node ${CLAUDE_PLUGIN_ROOT}/scripts/run-scanner.mjs <tool> <rawFile> <runDir> <RUN_ID>`.
2. **Merge** — `node ${CLAUDE_PLUGIN_ROOT}/scripts/findings.mjs merge <runDir>` (refuses to overwrite without `--force`). Report dropped counts honestly.
3. **Verify** — dispatch one `sec:verifier` per agent-sourced candidate finding (machine-proven scanner findings skip via the trusted-verified shortcut). Verdicts written back into `findings.json`.
4. **Enrich** — `node ${CLAUDE_PLUGIN_ROOT}/scripts/enrich.mjs enrich <runDir>` (CWE→OWASP, EPSS/KEV).
5. **Score** — `node ${CLAUDE_PLUGIN_ROOT}/scripts/score.mjs score <runDir>` (priority + bucket).
6. **Report** — `node ${CLAUDE_PLUGIN_ROOT}/scripts/render-report.mjs <runDir>` then `open <runDir>/report.html`.

## Exclusions

Read `${CLAUDE_PLUGIN_ROOT}/data/exclusions.md` AND the project's `security/fp-rules.md` before any hunting. Apply them as a pre-filter — do not generate a finding only to drop it.

## Authorization

Scanning a codebase the user controls needs no special gate. Dynamic/live testing and cloud reads (Phases 2 & 4) require an `authorization` block in `sec.config.json` — never send a request or call a cloud API without it.
