# Validation & Honest Limitations

A security tool that *claims* low false positives but is only ever run on a rigged demo is
marketing, not engineering. This document records what the plugin was actually measured against,
what it got right, and — more importantly — what it got wrong. The point of a tool like this is to
*save* a reviewer time; if you can't trust its output, it does the opposite. So here is the
unvarnished picture.

## TL;DR

| Target | What it found | Honest verdict |
|---|---|---|
| Planted-vuln fixture (small, rigged) | 12/12 planted vulns, 0 false positives | A **sanity check**, not a precision benchmark — I designed the vulns *and* the app |
| Real ~171k-LOC Next.js + Supabase app (20 API routes hand-audited) | 4 genuine vulnerabilities (2× SSRF, a cross-tenant IDOR, an unauth state-changing endpoint) | Real value — these are logic flaws pattern scanners miss |
| Same real app | 2 confident **CRITICAL false positives** + a wall of secret-scan noise | The loudest alarms were the wrong ones; surfaced two real bugs in the tool |

**Bottom line: treat it as a strong lead-generator that a human verifies, not as an authority.**

---

## 1. The fixture (sanity check)

`fixtures/vuln-app/` contains ~12 planted vulnerabilities (SQLi, command injection, XSS, IDOR,
missing authz, weak hashing, bad RNG, sensitive logging, hardcoded secret, vulnerable dependency,
insecure Dockerfile/Terraform, plus NHI and MCP-agent issues) and a set of planted **non**-vulns
(parameterized query, framework-escaped output, client check with a matching server check, benign
log, test-fixture secret).

Result: **recall 1.0 (12/12), 0 false positives**, via the full pipeline (scanners + hunters →
merge → score → benchmark).

**Why this number is weak:** I wrote both the vulnerabilities and the code they live in. Of course
the hunters found vulns I planted to be found. It proves the plumbing works end-to-end and that the
verifier correctly rejects the planted non-vulns — it says **nothing** about precision on code
nobody rigged. That requires real targets.

## 2. A real production codebase

I pointed the tool at a real **~171k-LOC Next.js + React + TypeScript + Supabase** application
(20 first-party API route handlers; auth via Supabase session + Row-Level Security). I then
**hand-verified every finding against the actual source and the database RLS policies** — which is
the only thing that makes a false-positive number honest. (The app is not named here and no
vulnerable code is reproduced; specifics were reported privately to its owner.)

### 2a. Secret scanning: 239 findings, **0 real, ~100% false positive**

`gitleaks` as the skill wired it returned **239** hits. Breakdown:

- **173** in `.next/` build cache (turbopack `.sst`, manifests, prerender output)
- **38** in a sibling worktree's `.next/` artifacts
- **28** in three env files — all of which were **gitignored**

Scanning only **git-tracked content** returned **0**. There were no secrets committed to the repo.

This exposed a **real bug in the plugin**: the skills define `scan.ignorePaths` but never pass them
to the scanner invocation, so gitleaks walked 3.1 GB of build artifacts (48 s) and would have buried
the user in noise. *(Fix: enforce `ignorePaths` as scanner excludes, and/or scan git-tracked content
by default. Tracked as a known issue below.)*

### 2b. Code hunters on the 20 API routes

Three hunters (auth, injection, exposure) produced **9 distinct findings**. After reading the code
and the RLS migrations, my hand-verified classification:

| Finding | Verdict |
|---|---|
| Cross-tenant IDOR: a route uses the RLS-bypassing service-role client with **no tenant filter** | **True positive** (real; data was low-sensitivity, so ~medium not the claimed high) |
| Blind SSRF: unauthenticated endpoint `fetch()`es an attacker-controlled host (not path-only) | **True positive** |
| Second SSRF of the same class on a sibling endpoint | **True positive** |
| Missing authorization on an unauthenticated state-changing endpoint | **True positive** (weak — impact leans toward resource-triggering) |
| Raw database error messages returned to the client (CWE-209), ×2 routes | **True but low** (over-rated as medium) |
| Missing auth on an SSE endpoint | **Borderline** (data is RLS-protected; residual is close to the DoS class the tool is told to exclude) |
| **CRITICAL: "brand data accessible without authentication"** | **FALSE POSITIVE** — a deliberate `*_public_read` RLS policy makes that data anonymously readable *by design* (it's rendered on the public site) |
| **CRITICAL: "endpoint reads OAuth tokens for any id"** | **FALSE POSITIVE** — the relevant table's RLS is scoped to `user_id`; an anonymous query returns zero rows, and the tokens never reach the client anyway |

### 2c. The honest numbers

- **4 solid true positives** — the SSRFs and the service-role cross-tenant IDOR are exactly the
  *authorization/logic* flaws that grep-based scanners miss and that the agent hunters exist to
  catch. Genuine value.
- **2 clear false positives — and they were both the CRITICAL-rated findings.** The tool's loudest
  alarms were wrong, because the hunters didn't reason about Supabase **Row-Level Security** (an
  intentional public-read policy, and a user-scoped policy).
- **3 borderline/low** findings inflated the count.

**Precision ≈ 44% high-value (4/9), ≈ 78% counting the low-severity-but-true ones.** That is **not**
the "near-zero false positives" an earlier draft of the README implied.

### 2d. Two caveats that cut both ways

1. **The per-finding verifier was *not* run in this measurement** (skipped for speed). The verifier
   exists precisely to catch the two false positives by checking framework protections like RLS — so
   the *shipped* pipeline may do better. But I can't claim it would: the verifier is itself an LLM and
   could miss the same nuance. **This needs measuring, not assuming.**
2. The hunters were otherwise **conservative and well-reasoned** — the injection hunter explicitly
   ruled out SQLi (Supabase parameterizes), ruled out a CSS-injection route, and excluded
   open-redirect. The failures were specifically about **cross-table authorization reasoning**, which
   is genuinely hard.

## 3. What this changes (known issues / roadmap)

Surfaced directly by the real-repo run:

1. **Enforce `scan.ignorePaths` in scanner invocations** (exclude `.next`, `node_modules`,
   worktrees, build output) and prefer git-tracked scanning for secrets. *(The single biggest
   precision win.)*
2. **Teach the hunters and verifier to read authorization context** (RLS policies, middleware,
   framework guards) before rating an "unauthenticated read" as critical.
3. **Measure the verifier-on false-positive rate** across several real repos and publish the number.
4. Bundle an **offline Opengrep ruleset** so SAST doesn't depend on a registry over the network.
5. Implement the GCP/Azure/GitHub cloud-NHI adapters (only AWS's credential-report format is wired
   today).

## 4. Environment notes (reproducing these results)

Some scanners are network/host-gated and degrade to *coverage gaps by design* when unavailable
(reported honestly in the run, never silently dropped):

- **Opengrep** `--config auto` needs registry access over TLS.
- **Trivy** needs more memory than a constrained sandbox allows.
- **nuclei / testssl.sh** and the **Playwright** dynamic prober need network and a browser.

In the measurements above, gitleaks + OSV-Scanner + the agent hunters ran for real; the SAST/IaC
deterministic floor was environment-gated, and the agent hunters covered those classes — which is
why fixture recall stayed complete without them.

## 5. Non-Human-Identity evaluation (the `/sec:nhi` + `/sec:rotate` path)

I also exercised the NHI capability against a real production Next.js + Supabase app
(inventory + posture + ownership, all hand-verified; no app named, no secret values captured —
only credential *names*).

**`/sec:nhi` (static inventory + posture):** inventoried 19 distinct non-human identities and
produced **4 findings — all of which I confirmed as legitimate posture issues (no false positives
in this pass):**

- **HIGH (NHI5 – over-privilege):** a single RLS-*bypassing* service-role "god" key used across
  ~40 files, including authenticated user actions that rely on **manual tenant filters instead of
  RLS**. Verified against the code — and it's the *systemic root cause* of the cross-tenant IDOR
  the AppSec pass found separately. A genuinely valuable, architecture-level catch.
- **MEDIUM (NHI2/NHI9 – sprawl/reuse):** a `.env.local.bak` duplicating ~25 production secrets in
  plaintext next to `.env.local` (both gitignored, so not a repo leak — but real local secret
  sprawl). Sharp catch.
- **MEDIUM (NHI4/NHI7 – key management):** the token-encryption key is a single static key with no
  rotation or versioning, so every stored OAuth token is permanently bound to one key. Verified in
  the crypto module.
- **LOW (NHI2/NHI5):** an over-provisioned management PAT present in env with no in-app usage.

**Why this pass was cleaner than the AppSec hunters** (which produced two CRITICAL false positives):
NHI posture is largely about **inventory and configuration facts** — what credentials exist, where a
god-key is used, whether a key rotates — which is far less prone to the exploit-path over-reasoning
that caused the earlier RLS-related false positives. Identity posture plays to the tool's strengths.

**`/sec:rotate` surfaced an honest limitation.** Asked for the blast radius of rotating the
service-role key, it reported **2 consumers** (the files that read the env var directly) — not the
~43 files that use it via a wrapper function. Its consumer search is a literal grep of the secret's
*name*, so it's accurate for directly-referenced secrets (env/CI/config) but **under-counts secrets
accessed through an accessor/helper.** Roadmap: trace through wrapper functions for a true blast
radius.

**Takeaway:** on identity posture the tool was both useful and precise here — but `/sec:rotate`'s
blast-radius needs call-graph awareness before you'd trust its number for a wrapped secret.
