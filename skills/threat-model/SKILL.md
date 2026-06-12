---
name: threat-model
description: Use when the user wants a threat model — "threat model this app", "STRIDE analysis", "what's our attack surface?", "/sec:threat-model". Runs the threat-modeler agent over the codebase and writes security/threat-model.md plus hunter focus areas.
argument-hint: ""
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first.

## Steps

1. Ensure `security/` exists (suggest `/sec:init` if NOT_CONFIGURED, but you can proceed against the cwd).
2. Dispatch one `sec:threat-modeler` Agent:
   ```
   Build a STRIDE threat model. Parameters:
   - PROJECT_ROOT: <repo path>
   - OUT: security/threat-model.md
   - STACK: <stack summary from sec.config.json, or "detect it">
   Follow your agent instructions.
   ```
3. When it finishes, show the user the system overview, the top threats, and the "Hunter focus areas". Tell them the focus areas are consumed by `/sec:scan` (paste them into `security/fp-rules.md`'s sibling or mention them when scanning) and offer to run `/sec:scan` next.
4. The model lives at `security/threat-model.md` — suggest committing it.
