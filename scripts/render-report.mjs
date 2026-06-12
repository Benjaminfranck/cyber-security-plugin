// Self-contained HTML report + SARIF 2.1.0 export. Zero dependencies.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLOR = { critical: '#b3001b', high: '#e85d26', medium: '#d9a300', low: '#3a7', info: '#789' };
const BUCKETS = ['P0', 'P1', 'P2', 'P3'];

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function findingCard(f) {
  const sev = f.severity ?? 'info';
  const loc = f.location ? `${esc(f.location.file)}:${esc(f.location.line)}` : (f.endpoint ? esc(f.endpoint.url) : '');
  const owasp = (f.owasp ?? []).map(esc).join(', ');
  const verified = f.verified ? '✓ verified' : (f.verification?.verdict === 'rejected' ? '✗ rejected' : 'unverified');
  return `
  <div class="card" style="border-left:6px solid ${SEV_COLOR[sev]}">
    <div class="row">
      <span class="badge" style="background:${SEV_COLOR[sev]}">${esc(sev.toUpperCase())}</span>
      <span class="bucket">${esc(f.scores?.bucket ?? '')}</span>
      <strong>${esc(f.title)}</strong>
      <span class="meta">${esc(f.cwe)}${owasp ? ' · ' + owasp : ''}${f.scores?.cvss ? ' · CVSS ' + esc(f.scores.cvss) : ''} · ${esc(verified)}</span>
    </div>
    <div class="loc">${loc}</div>
    ${f.description ? `<p>${esc(f.description)}</p>` : ''}
    ${f.exploit_scenario ? `<p class="exploit"><b>Exploit:</b> ${esc(f.exploit_scenario)}</p>` : ''}
    ${f.evidence?.snippet ? `<pre>${esc(f.evidence.snippet)}</pre>` : ''}
    ${f.evidence?.secretMasked ? `<pre>secret: ${esc(f.evidence.secretMasked)}</pre>` : ''}
    ${f.fix?.recommendation ? `<p class="fix"><b>Fix:</b> ${esc(f.fix.recommendation)}</p>` : ''}
  </div>`;
}

const NHI_CODES = ['NHI1','NHI2','NHI3','NHI4','NHI5','NHI6','NHI7','NHI8','NHI9','NHI10'];
export function nhiScorecard(findings) {
  const card = Object.fromEntries(NHI_CODES.map(c => [c, { count: 0, worst: null }]));
  for (const f of findings ?? []) {
    for (const code of f.owasp ?? []) {
      if (!card[code]) continue;
      card[code].count++;
      if (card[code].worst == null || SEV_ORDER.indexOf(f.severity) < SEV_ORDER.indexOf(card[code].worst)) card[code].worst = f.severity;
    }
  }
  return card;
}
function nhiScorecardHtml(findings) {
  const hasNhi = findings.some(f => f.category === 'nhi' || f.category === 'agent-identity');
  if (!hasNhi) return '';
  const card = nhiScorecard(findings);
  const rows = NHI_CODES.map(c => `<tr><td>${c}</td><td>${card[c].count}</td><td>${esc(card[c].worst ?? '—')}</td></tr>`).join('');
  return `<h2>OWASP NHI Top 10 scorecard</h2><table class="card"><tr><th>Category</th><th>Findings</th><th>Worst</th></tr>${rows}</table>`;
}

export function renderHtml({ findings, meta }) {
  const byBucket = BUCKETS.map(b => ({ b, items: findings.filter(f => (f.scores?.bucket ?? 'P3') === b) }));
  const counts = SEV_ORDER.map(s => `${findings.filter(f => f.severity === s).length} ${s}`).join(' · ');
  const sections = byBucket.filter(g => g.items.length).map(g =>
    `<h2>${esc(g.b)} <span class="n">(${g.items.length})</span></h2>${g.items.map(findingCard).join('')}`).join('');
  return `<!doctype html><html><head><meta charset="utf-8"><title>sec report ${esc(meta.runId)}</title>
<style>
  body{font:14px/1.5 system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;color:#1a1a2e}
  h1{margin-bottom:.2rem} .sub{color:#667}
  .card{margin:.6rem 0;padding:.7rem 1rem;background:#fafafe;border-radius:8px}
  .row{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}
  .badge{color:#fff;padding:.05rem .5rem;border-radius:4px;font-size:.72rem;font-weight:700}
  .bucket{font-weight:700;color:#444} .meta{color:#667;font-size:.82rem}
  .loc{font-family:ui-monospace,monospace;color:#558;font-size:.82rem;margin:.2rem 0}
  pre{background:#1a1a2e;color:#e8e8f0;padding:.5rem;border-radius:6px;overflow:auto;font-size:.8rem}
  .exploit{color:#b3001b}.fix{color:#176}.n{color:#999;font-weight:400}
</style></head><body>
<h1>Security review</h1>
<p class="sub">${esc(meta.target ?? '')} · run ${esc(meta.runId)} · ${findings.length} findings · ${esc(counts)}</p>
${nhiScorecardHtml(findings)}${sections || '<p>No findings above the confidence gate. 🎉</p>'}
</body></html>`;
}

export function findingsToSarif(findings) {
  const rulesMap = new Map();
  const results = findings.map(f => {
    if (!rulesMap.has(f.cwe)) {
      rulesMap.set(f.cwe, {
        id: f.cwe, name: f.title,
        properties: { 'security-severity': String(f.scores?.cvss ?? ''), tags: [`external/cwe/${f.cwe.toLowerCase()}`, ...(f.owasp ?? [])] }
      });
    }
    return {
      ruleId: f.cwe,
      level: f.severity === 'critical' || f.severity === 'high' ? 'error' : (f.severity === 'medium' ? 'warning' : 'note'),
      message: { text: f.title },
      locations: f.location ? [{ physicalLocation: { artifactLocation: { uri: f.location.file }, region: { startLine: f.location.line ?? 1 } } }] : [],
      properties: { priority: f.scores?.priority, bucket: f.scores?.bucket, epss: f.scores?.epss, kev: f.scores?.kev, verified: f.verified }
    };
  });
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{ tool: { driver: { name: 'sec', informationUri: 'https://example.com/sec', rules: [...rulesMap.values()] } }, results }]
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const runDir = process.argv[2];
  if (!runDir) { console.error('usage: node render-report.mjs <runDir>'); process.exit(1); }
  const data = JSON.parse(readFileSync(join(runDir, 'findings.json'), 'utf8'));
  const meta = existsSync(join(runDir, 'run.json')) ? JSON.parse(readFileSync(join(runDir, 'run.json'), 'utf8')) : { runId: runDir };
  const visible = (data.findings ?? []).filter(f => f.verification?.verdict !== 'rejected');
  writeFileSync(join(runDir, 'report.html'), renderHtml({ findings: visible, meta }));
  writeFileSync(join(runDir, 'report.sarif'), JSON.stringify(findingsToSarif(visible), null, 2));
  console.log(`report: ${join(runDir, 'report.html')} (${visible.length} findings) + report.sarif`);
}
