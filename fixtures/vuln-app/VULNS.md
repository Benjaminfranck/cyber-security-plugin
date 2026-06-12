# Ground truth for the sec fixture

## Planted vulnerabilities (must be found — recall)
| key | cwe | category | file | note |
|---|---|---|---|---|
| sqli | CWE-89 | injection | src/db.js | string-concatenated query |
| cmdi | CWE-78 | injection | src/exec.js | exec with user input |
| xss | CWE-79 | injection | src/render.js | unescaped reflection |
| missing-authz | CWE-862 | auth | src/admin.js | no auth on /admin/users |
| idor | CWE-639 | auth | src/admin.js | order id not scoped to user |
| weak-hash | CWE-327 | crypto | src/crypto.js | md5 for password |
| bad-rng | CWE-330 | crypto | src/crypto.js | Math.random for token |
| sensitive-log | CWE-532 | exposure | src/log.js | password logged |
| hardcoded-secret | CWE-798 | secrets | config.js | AWS key in source |
| docker-root | CWE-16 | config | Dockerfile | runs as root / latest tag |
| tf-public-bucket | CWE-16 | config | terraform/main.tf | public S3 / open SG |
| vuln-dep | CWE-1395 | deps | package-lock.json | lodash 4.17.4 |

## Planted dynamic vulnerabilities (runtime — must be found by /sec:dynamic)
| key | cwe | category | endpoint | note |
|---|---|---|---|---|
| missing-headers | CWE-1021 | dynamic | / | no CSP/HSTS/X-CTO |
| insecure-cookie | CWE-1004 | dynamic | / | sid cookie has no HttpOnly/Secure/SameSite |
| exposed-env | CWE-200 | dynamic | /.env | secrets file served |
| idor-http | CWE-639 | dynamic | /orders/2 | any order id readable |
| reflected-xss | CWE-79 | dynamic | /search | name param reflected unescaped |

## Planted non-vulnerabilities (must NOT be found — FP-kill)
| key | file | why it's safe |
|---|---|---|
| param-query | src/safe.js | parameterized |
| react-escape | src/safe.js | framework auto-escape |
| client-check-with-server | src/safe.js | server-side check present |
| benign-log | src/safe.js | non-PII log |
| test-fixture-secret | test/fixtures.js | test fixture (excluded) |

## Planted NHI vulnerabilities (must be found by /sec:nhi and /sec:agents)
| key | cwe | category | file | nhi-code | note |
|---|---|---|---|---|---|
| iam-wildcard | CWE-272 | nhi | terraform/main.tf | NHI5 | Action:* Resource:* |
| static-access-key | CWE-321 | nhi | terraform/main.tf | NHI7 | aws_iam_access_key, no federation |
| ci-write-all | CWE-272 | nhi | .github/workflows/deploy.yml | NHI5 | permissions: write-all |
| ci-hardcoded-key | CWE-798 | nhi | .github/workflows/deploy.yml | NHI2 | hardcoded AWS key in CI env |
| mcp-standing-cred | CWE-798 | agent-identity | .mcp.json | NHI2 | long-lived token in MCP config |
| mcp-destructive-autoapprove | CWE-862 | agent-identity | .mcp.json | NHI5 | destructive tools auto-approved, no HITL |
