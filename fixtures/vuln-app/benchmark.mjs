// Parse VULNS.md ground truth and score a findings list for recall + FP-kill. Zero deps.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import process from 'node:process';

export function parseGroundTruth(vulnsMdPath) {
  const md = readFileSync(vulnsMdPath, 'utf8');
  const rows = (section) => {
    const start = md.indexOf(section);
    if (start === -1) return [];
    // Bound the slice to this section only: stop at the next "## " header.
    const after = md.slice(start + section.length);
    const end = after.indexOf('\n## ');
    const slice = end === -1 ? after : after.slice(0, end);
    return slice.split('\n')
      .filter(l => l.startsWith('|') && !/^\|\s*-+/.test(l))      // table rows, not the separator
      .map(l => l.split('|').map(c => c.trim()).filter(Boolean))
      .filter(c => c[0] !== 'key');                               // drop the column-header row only (exact match, not substring)
  };
  const vulns = rows('## Planted vulnerabilities').map(c => ({ key: c[0], cwe: c[1], category: c[2], file: c[3] }));
  const nonVulns = rows('## Planted non-vulnerabilities').map(c => ({ key: c[0], file: c[1] }));
  return { vulns, nonVulns };
}

export function scoreRun(gt, findings) {
  const hit = (v) => findings.some(f => f.cwe === v.cwe && (f.location?.file ?? '').endsWith(v.file.split('/').pop()));
  const found = gt.vulns.filter(hit);
  const missed = gt.vulns.filter(v => !hit(v));
  // FP = a finding whose file is a known non-vuln file and is NOT also a planted vuln location.
  const vulnFiles = new Set(gt.vulns.map(v => v.file.split('/').pop()));
  const nonVulnFiles = new Set(gt.nonVulns.map(n => n.file.split('/').pop()));
  const falsePositives = findings.filter(f => {
    const base = (f.location?.file ?? '').split('/').pop();
    return nonVulnFiles.has(base) && !vulnFiles.has(base);
  }).length;
  return { found: found.length, missed, recall: gt.vulns.length ? found.length / gt.vulns.length : 0, falsePositives };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  // usage: node benchmark.mjs <VULNS.md> <findings.json>
  const [gtPath, findingsPath] = process.argv.slice(2);
  const gt = parseGroundTruth(gtPath);
  const findings = JSON.parse(readFileSync(findingsPath, 'utf8')).findings ?? [];
  const r = scoreRun(gt, findings);
  console.log(JSON.stringify({ recall: r.recall, found: r.found, total: gt.vulns.length, missed: r.missed.map(m => m.key), falsePositives: r.falsePositives }, null, 2));
  // DoD gate: recall ≥ 0.8 and falsePositives === 0
  if (r.recall < 0.8 || r.falsePositives > 0) process.exit(1);
}
