// Read-only run digest for /sec:status. Zero dependencies.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';

function tally(arr, keyFn) {
  const m = {};
  for (const x of arr) { const k = keyFn(x); if (k != null) m[k] = (m[k] ?? 0) + 1; }
  return m;
}

export function digest({ findings } = {}) {
  const f = findings ?? [];
  const byBucket = tally(f, x => x.scores?.bucket);
  const byStatus = tally(f, x => x.status ?? 'open');
  const bySeverity = tally(f, x => x.severity);
  const byCategory = tally(f, x => x.category);
  const openCount = f.filter(x => (x.status ?? 'open') === 'open').length;
  const openHigh = f.filter(x => (x.status ?? 'open') === 'open' && ['P0', 'P1'].includes(x.scores?.bucket)).length;
  let suggestedNext;
  if (f.length === 0) suggestedNext = 'No findings yet — run /sec:scan (static) or /sec:dynamic (live app).';
  else if (openHigh > 0) suggestedNext = `${openHigh} open P0/P1 finding(s) — run /sec:fix to remediate.`;
  else if (openCount > 0) suggestedNext = `${openCount} open lower-priority finding(s) — review the report or /sec:fix.`;
  else suggestedNext = 'All findings resolved. Re-run /sec:scan after changes.';
  return { total: f.length, openCount, byBucket, byStatus, bySeverity, byCategory, suggestedNext };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  // usage: node status.mjs <runDir>   (or a security/runs dir → picks latest)
  let runDir = process.argv[2];
  if (runDir && !existsSync(join(runDir, 'findings.json')) && existsSync(runDir)) {
    const runs = readdirSync(runDir).filter(n => n.startsWith('RUN-')).sort().reverse();
    if (runs[0]) runDir = join(runDir, runs[0]);
  }
  const file = join(runDir ?? '', 'findings.json');
  if (!existsSync(file)) { console.log(JSON.stringify(digest({ findings: [] }), null, 2)); process.exit(0); }
  const data = JSON.parse(readFileSync(file, 'utf8'));
  console.log(JSON.stringify(digest(data), null, 2));
}
