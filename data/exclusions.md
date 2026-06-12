# Default false-positive exclusions (read before scanning)

Do NOT report a finding in any of these classes unless there is a concrete, proven, high-impact exploit path. These mirror Anthropic's published `/security-review` exclusions.

## Never report
- Denial of service / resource exhaustion / lack of rate limiting.
- Generic "missing input validation" without a proven injection/impact.
- Open redirect (unless it enables a concrete account-takeover chain).
- Theoretical race conditions / timing attacks without a demonstrated window.
- Memory-safety issues in memory-safe languages (JS/TS, Python, Go, Java, Rust safe code).
- "Outdated dependency" without a specific CVE that applies to used code.
- Log spoofing / log injection of non-sensitive data.
- SSRF where the attacker controls only the URL path (not host/scheme).
- Regex injection / ReDoS.
- Anything in markdown, docs, comments, or test fixtures.

## Trust precedents (these are NOT vulnerabilities)
- Environment variables and CLI flags are trusted inputs.
- React/Angular/Vue auto-escape — XSS only when `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`, or equivalent is used.
- Client-side permission/visibility checks are not security findings — the backend is responsible. (Report the *missing backend check* instead, if present.)
- Logging non-PII, non-secret data is not a finding.
- Including user-controlled content in an AI system prompt is not, by itself, a vulnerability.

## Confidence gate
Report only findings you assess at ≥ 0.8 confidence after analysis. Each finding MUST carry a concrete `exploit_scenario` (who, what input, what impact) and a `location`/`endpoint`. No evidence ⇒ no finding.
