#!/usr/bin/env bash
set -euo pipefail
proj="${CLAUDE_PROJECT_DIR:-$PWD}"
if [ -f "$proj/security/sec.config.json" ]; then
  cat <<'EOF'
{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"This project is security-enabled (security/sec.config.json present). Use the /sec:* skills: /sec:scan (full static sweep), /sec:secrets, /sec:deps, /sec:init (reconfigure)."}}
EOF
fi
exit 0
