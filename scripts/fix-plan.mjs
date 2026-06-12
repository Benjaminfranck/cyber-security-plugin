// Build the prioritized fix plan from findings.json. Zero dependencies.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';

const REVIEW_CATEGORIES = new Set(['auth', 'crypto']); // patches here pause for user review
const BUCKET_ORDER = { P0: 0, P1: 1, P2: 2, P3: 3 };

const isCandidate = (f) =>
  f.status === 'open' && (f.verified === true || f.verification?.method === 'trusted');

export function buildFixPlan(findings, { batch } = {}) {
  const candidates = [];
  const excluded = [];
  for (const f of findings ?? []) {
    if (f.status && f.status !== 'open') { excluded.push({ id: f.id, reason: `status not open (${f.status})` }); continue; }
    if (!isCandidate(f)) { excluded.push({ id: f.id, reason: 'unverified (failed the confidence/verifier gate)' }); continue; }
    if (batch && (f.scores?.bucket ?? 'P3') !== batch) { excluded.push({ id: f.id, reason: `outside batch ${batch}` }); continue; }
    candidates.push({ ...f, needsReview: REVIEW_CATEGORIES.has(f.category) });
  }
  candidates.sort((a, b) => (b.scores?.priority ?? 0) - (a.scores?.priority ?? 0)
    || (BUCKET_ORDER[a.scores?.bucket] ?? 9) - (BUCKET_ORDER[b.scores?.bucket] ?? 9));
  return { candidates, excluded };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  // usage: node fix-plan.mjs <runDir> [--batch=P0]
  const args = process.argv.slice(2);
  const runDir = args.find(a => !a.startsWith('--'));
  const batch = (args.find(a => a.startsWith('--batch=')) || '').split('=')[1];
  const file = join(runDir, 'findings.json');
  if (!existsSync(file)) { process.stderr.write(`error: ${file} not found\n`); process.exit(1); }
  const data = JSON.parse(readFileSync(file, 'utf8'));
  const plan = buildFixPlan(data.findings ?? [], { batch });
  console.log(JSON.stringify(plan, null, 2));
}
