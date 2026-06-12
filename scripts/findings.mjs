// Findings schema utilities for the sec plugin. Zero dependencies.
// Schema: docs/superpowers/specs/2026-06-12-sec-framework-design.md §4.3–4.4
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const CATEGORIES = ['injection', 'auth', 'crypto', 'exposure', 'config', 'secrets', 'deps', 'dynamic', 'nhi', 'agent-identity'];
export const STATUSES = ['open', 'fixed', 'accepted-risk', 'false-positive', 'blocked'];

const isAgentSource = (s) => typeof s === 'string' && s.startsWith('agent-');

// Evidence rule (§4.3): static → location + (snippet|scannerRef); secrets → secretMasked + location;
// dynamic → request/response or screenshot; agent → additionally exploit_scenario.
function checkEvidence(f) {
  const errors = [];
  const ev = f.evidence ?? {};
  if (f.category === 'secrets') {
    if (!ev.secretMasked) errors.push('evidence rule: secrets finding needs evidence.secretMasked');
    if (!f.location) errors.push('evidence rule: secrets finding needs location');
  } else if (f.category === 'dynamic') {
    const hasReqRes = ev.request && ev.response;
    if (!hasReqRes && !ev.screenshot && !f.endpoint) {
      errors.push('evidence rule: dynamic finding needs request/response, screenshot, or endpoint');
    }
  } else {
    if (!f.location && !f.endpoint) errors.push('evidence rule: finding needs location or endpoint');
    if (!ev.snippet && !ev.scannerRef && !ev.request) {
      errors.push('evidence rule: finding needs evidence.snippet or evidence.scannerRef');
    }
  }
  if (isAgentSource(f.source) && !f.exploit_scenario) {
    errors.push('evidence rule: agent finding needs exploit_scenario');
  }
  return errors;
}

export function validateFinding(f) {
  if (!f || typeof f !== 'object') return { valid: false, errors: ['not an object'] };
  const errors = [];
  if (!f.id) errors.push('missing id');
  if (!f.source) errors.push('missing source');
  if (!CATEGORIES.includes(f.category)) errors.push(`invalid category: ${f.category}`);
  if (typeof f.cwe !== 'string' || !/^CWE-\d+$/.test(f.cwe)) errors.push(`invalid or missing cwe: ${f.cwe}`);
  if (!SEVERITIES.includes(f.severity)) errors.push(`invalid severity: ${f.severity}`);
  if (!f.title) errors.push('missing title');
  if (f.status && !STATUSES.includes(f.status)) errors.push(`invalid status: ${f.status}`);
  errors.push(...checkEvidence(f));
  return { valid: errors.length === 0, errors };
}

// Dedup on (file, line bucket of ±5, cwe). Scanner partialFingerprints, when present, take precedence.
export function dedupeKey(f) {
  if (f.fingerprint) return `fp:${f.fingerprint}`;
  const file = f.location?.file ?? f.endpoint?.url ?? 'nofile';
  const lineBucket = Math.floor((f.location?.line ?? 0) / 5);
  return [file, lineBucket, f.cwe].join('|');
}

export function mergeFindings(lists, opts = {}) {
  const seen = new Map();
  const dropped = [];
  for (const f of lists.flat()) {
    const { valid, errors } = validateFinding(f);
    if (!valid) { dropped.push({ id: f?.id ?? null, errors }); continue; }
    const key = dedupeKey(f);
    const existing = seen.get(key);
    if (!existing) {
      // Producers cannot smuggle verifier/fix state in.
      seen.set(key, { ...f, verified: false, status: 'open' });
      continue;
    }
    existing.duplicates = [...(existing.duplicates ?? []), f.id];
    // Keep worst severity.
    if (SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(existing.severity)) existing.severity = f.severity;
    // Scanner + agent agreement → confidence boost (capped at 0.99).
    const crossKind = isAgentSource(f.source) !== isAgentSource(existing.source);
    if (crossKind) existing.confidence = Math.min(0.99, Math.max(existing.confidence ?? 0.5, f.confidence ?? 0.5) + 0.1);
  }
  return { findings: [...seen.values()], dropped };
}

function cliMerge(runDir, force) {
  const rawDir = join(runDir, 'raw');
  if (!existsSync(rawDir)) { process.stderr.write(`error: ${rawDir} does not exist\n`); process.exit(1); }
  const outFile = join(runDir, 'findings.json');
  if (!force && existsSync(outFile)) { process.stderr.write('findings.json exists; re-run with --force to overwrite\n'); process.exit(1); }
  const dropped = [];
  const lists = readdirSync(rawDir).filter(n => n.endsWith('.json')).map(n => {
    try { return JSON.parse(readFileSync(join(rawDir, n), 'utf8')); }
    catch { dropped.push({ file: n, errors: ['unparseable JSON'] }); return []; }
  });
  const { findings, dropped: mergeDropped } = mergeFindings(lists);
  const allDropped = [...dropped, ...mergeDropped];
  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  writeFileSync(outFile, JSON.stringify({ findings, dropped: allDropped }, null, 2));
  console.log(`merged: ${findings.length} findings; dropped (evidence rule): ${allDropped.length}`);
  if (allDropped.length) console.log(JSON.stringify(allDropped, null, 2));
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const args = process.argv.slice(2);
  const force = args.includes('--force');
  const [cmd, runDir] = args.filter(a => !a.startsWith('--'));
  if (cmd === 'merge' && runDir) cliMerge(runDir, force);
  else { console.error('usage: node findings.mjs merge <runDir> [--force]'); process.exit(1); }
}
