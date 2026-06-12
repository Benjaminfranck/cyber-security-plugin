---
name: agents
description: Use when the user wants to audit AI-agent / MCP identity security — "audit my MCP servers", "check my agent's permissions", "is my AI agent over-privileged?", "agent security", "/sec:agents". Audits MCP server definitions, tool manifests, agent-framework configs, and .claude/copilot configs for standing credentials, unscoped tool access, and destructive tools without human-in-the-loop.
argument-hint: ""
---

Project config: !`cat security/sec.config.json 2>/dev/null || echo "NOT_CONFIGURED"`

Read `${CLAUDE_PLUGIN_ROOT}/skills/sec-core/SKILL.md` first.

## Steps

1. `RUN_ID=RUN-$(date +%Y%m%d-%H%M%S)`; `RUN_DIR=security/runs/$RUN_ID`; `mkdir -p $RUN_DIR/raw`; write `run.json` (`mode: agents`).
2. Locate agent-surface files: `.mcp.json`, `**/mcp*.json`, `.claude/settings*.json`, copilot configs, LangChain/CrewAI/AutoGen configs, tool manifests. If none found, tell the user there is no AI-agent surface here and stop.
3. Dispatch `sec:agent-identity-hunter` (SCOPE = those files) per its instructions → `raw/agent-agent-identity.json`.
4. Pipeline: `findings.mjs merge` → verify (one `sec:verifier` per finding) → `enrich.mjs enrich` → `score.mjs score` → `render-report.mjs`.
5. Summary: findings by severity (standing creds, unscoped tools, destructive-without-HITL), the NHI scorecard, report path. Recommend scoping tools, adding human-in-the-loop on destructive tools, and moving agent credentials to a vault / using ephemeral JIT credentials.
