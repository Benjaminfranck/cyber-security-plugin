// Priority scoring for the sec plugin. Zero dependencies.
// Formula: docs/superpowers/specs/2026-06-12-sec-framework-design.md §3
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';

const SEVERITY_CVSS = { critical: 9.0, high: 7.5, medium: 5.0, low: 3.0, info: 1.0 };
const EPSS_FLOOR = 0.05;

export function reachFactor(r) {
  switch (r) {
    case 'reachable': return 1.0;
    case 'conditionally_reachable': return 0.6;
    case 'unreachable': return 0.05;
    default: return 0.4; // unknown
  }
}

// First-party (no-CVE) exploitability: SSVC decision points rendered as a number.
export function exploitabilityHeuristic({ exposure, attackerControlled } = {}) {
  if (exposure === 'internet') return attackerControlled ? 0.9 : 0.6;
  if (exposure === 'internal') return attackerControlled ? 0.4 : 0.3;
  return 0.2; // local / unspecified
}

export function computePriority(s = {}) {
  const cvss = typeof s.cvss === 'number' ? s.cvss : (SEVERITY_CVSS[s.severity] ?? 5.0);
  const exploit = Number.isFinite(s.epss)
    ? Math.max(s.epss, EPSS_FLOOR)
    : exploitabilityHeuristic(s);
  let priority = (cvss / 10) * exploit * reachFactor(s.reachability) * 10;
  if (s.kev) priority = Math.max(priority, 9.0);
  if (s.reachability === 'unreachable' && !s.kev) priority = Math.min(priority, 2.0);
  return Math.round(priority * 10) / 10;
}

export function bucket(p) {
  if (p >= 8) return 'P0';
  if (p >= 5) return 'P1';
  if (p >= 2) return 'P2';
  return 'P3';
}

// NHI identities that are old (created long ago) or idle (unused) are higher risk.
export function stalenessMultiplier(nhi) {
  if (!nhi) return 1.0;
  const age = Number(nhi.ageDays) || 0;
  const idle = Number(nhi.lastUsedDays) || 0;
  let m = 1.0;
  if (age >= 365 || idle >= 180) m += 0.3;       // long-lived / long-idle
  if (age >= 90 || idle >= 30) m += 0.2;          // moderately stale
  return Math.min(1.5, m);
}

// App-sec categories are attacker-facing by nature, and a code hunter only reports a finding it
// traced from input to a reachable sink — so default their exposure/reachability accordingly.
// (Dependency/CVE findings are NOT defaulted: their reachability is genuinely unknown and EPSS/KEV
// drive their priority — that is where deliberate deprioritization belongs.)
const APP_SEC = new Set(['injection', 'auth', 'exposure', 'crypto', 'secrets', 'dynamic', 'config', 'nhi', 'agent-identity']);

export function scoreFinding(f) {
  const scores = { ...(f.scores ?? {}) };
  const firstParty = !f.cve;
  const appSec = APP_SEC.has(f.category);
  // Sensible defaults only when the producer left these unset (CVE findings keep their own values).
  const exposure = scores.exposure ?? (appSec ? 'internet' : undefined);
  const reachability = scores.reachability ?? (firstParty && appSec ? 'reachable' : undefined);
  const attackerControlled = f.attackerControlled ?? scores.attackerControlled ?? (appSec ? true : undefined);
  // Persist the resolved exposure/reachability so the report reflects what was scored.
  if (exposure != null) scores.exposure = exposure;
  if (reachability != null) scores.reachability = reachability;
  const input = { ...scores, severity: f.severity, exposure, reachability, attackerControlled };
  scores.priority = computePriority(input);
  scores.bucket = bucket(scores.priority);
  if ((f.category === 'nhi' || f.category === 'agent-identity') && f.nhi) {
    scores.priority = Math.min(10, Math.round(scores.priority * stalenessMultiplier(f.nhi) * 10) / 10);
    scores.bucket = bucket(scores.priority);
  }
  return { ...f, scores };
}

function cliScore(runDir) {
  const file = join(runDir, 'findings.json');
  if (!existsSync(file)) { process.stderr.write(`error: ${file} not found\n`); process.exit(1); }
  const data = JSON.parse(readFileSync(file, 'utf8'));
  data.findings = (data.findings ?? []).map(scoreFinding);
  // Sort by priority desc for the report.
  data.findings.sort((a, b) => (b.scores?.priority ?? 0) - (a.scores?.priority ?? 0));
  writeFileSync(file, JSON.stringify(data, null, 2));
  const counts = data.findings.reduce((m, f) => { const b = f.scores.bucket; m[b] = (m[b] ?? 0) + 1; return m; }, {});
  console.log(`scored ${data.findings.length} findings: ${JSON.stringify(counts)}`);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const [cmd, runDir] = process.argv.slice(2).filter(a => !a.startsWith('--'));
  if (cmd === 'score' && runDir) cliScore(runDir);
  else { console.error('usage: node score.mjs score <runDir>'); process.exit(1); }
}
