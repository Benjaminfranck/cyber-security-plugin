---
name: dynamic
description: Use when the user wants to test a RUNNING app for security issues — "test the live app", "dynamic security scan", "check my staging site's security", "DAST", "/sec:dynamic". Requires an authorization block in sec.config.json. Runs header/TLS/endpoint probes + nuclei safe templates + a Playwright dynamic-prober, all against an allowlisted target only.
argument-hint: "[url]"
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first. You are the ORCHESTRATOR.

## 1. Authorization gate (HARD — do this first)

- Resolve TARGET ($ARGUMENTS or `authorization.allowedOrigins[0]`). If config is NOT_CONFIGURED or has no `authorization` block ⇒ STOP and tell the user to run `/sec:init --with-cloud` (or add an `authorization` block). Never probe without it.
- Verify the target is authorized: `node ${CLAUDE_PLUGIN_ROOT}/scripts/authz.mjs "$TARGET" security/sec.config.json` — non-zero exit ⇒ ABORT with the printed reason. Re-check every URL you probe against the allowlist.
- Confirm the target is reachable (`curl -s -o /dev/null -w "%{http_code}" $TARGET`). Down ⇒ abort with a clear message.

## 2. Set up the run

`RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`; `RUN_DIR=security/runs/$RUN_ID`; `mkdir -p $RUN_DIR/raw`; write `run.json` with `mode: dynamic`, the target, and the authorization scope.

## 3. Deterministic probes (parallel Bash)

- `BIN=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-tools.sh nuclei testssl)`.
- **Headers/cookies:** `curl -sI "$TARGET"` → build a JSON `{ "headers": {...}, "cookies": [set-cookie values] }` → `node ${CLAUDE_PLUGIN_ROOT}/scripts/headers.mjs <that.json> $RUN_ID "$TARGET" > $RUN_DIR/raw/headers.json`.
- **TLS** (https targets only): `"$BIN/testssl.sh" --jsonfile $RUN_DIR/raw/testssl.json --quiet "$TARGET"` → `node ${CLAUDE_PLUGIN_ROOT}/scripts/run-scanner.mjs testssl $RUN_DIR/raw/testssl.json $RUN_DIR $RUN_ID`.
- **nuclei (safe templates only):** `"$BIN/nuclei" -u "$TARGET" -severity low,medium,high,critical -exclude-tags intrusive,fuzz,dos -sarif-export $RUN_DIR/raw/nuclei.sarif` → `run-scanner.mjs nuclei ...`. A failed/missing tool is a coverage gap, not a stop.

## 4. dynamic-prober (Playwright)

`PWCLI=$(${CLAUDE_PLUGIN_ROOT}/scripts/ensure-playwright.sh)`. Dispatch one `sec:dynamic-prober` Agent:

```
Probe this authorized app. Parameters:
- PWCLI: <path> · SESSION: sec-<RUN_ID>-prober · TARGET: <target>
- ALLOWED_ORIGINS: <authorization.allowedOrigins>
- RUN_DIR: <abs> · RUN_ID: <RUN_ID> · WORKER_ID: dynamic-prober
<if authorization.credentials present>: ROLE_A=<env name>, ROLE_B=<env name>, loginUrl=<...> for access-control testing.
Follow your agent instructions; stay on the allowlist; non-destructive only.
```

## 5. Merge → verify → enrich → score → report (reuse Phase 1)

- `node ${CLAUDE_PLUGIN_ROOT}/scripts/findings.mjs merge $RUN_DIR`
- Dispatch `sec:verifier` for each `source: dynamic` agent finding (deterministic header/TLS/nuclei findings carry machine evidence — trusted-verified, skip). For a dynamic finding, the verifier replays the request.
- `enrich.mjs enrich`, `score.mjs score`, `render-report.mjs`.
- `"$PWCLI" close-all` ALWAYS (even after aborts).

## 6. Summary

Findings table (severity · cwe · title · endpoint · verified), probes run / skipped (coverage), report path. Note the authorized scope you stayed within.
