import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { renderHtml, findingsToSarif } from './render-report.mjs';

const findings = [
  { id: 'RUN-1-opengrep-001', source: 'opengrep', category: 'injection', cwe: 'CWE-89',
    owasp: ['A05:2025'], severity: 'critical', confidence: 0.9, title: 'SQL injection',
    description: 'Concatenated query.', location: { file: 'src/db.ts', line: 42 },
    evidence: { snippet: 'db.query("..."+id)' }, scores: { cvss: 9.1, priority: 9.0, bucket: 'P0' },
    verified: true, status: 'open', fix: { recommendation: 'Parameterize.' } }
];

test('renderHtml includes title, severity badge, CWE and is self-contained', () => {
  const html = renderHtml({ findings, meta: { runId: 'RUN-1', target: '/repo' } });
  assert.ok(html.includes('SQL injection'));
  assert.ok(html.includes('CWE-89'));
  assert.ok(html.includes('A05:2025'));
  assert.ok(html.includes('P0'));
  assert.ok(!html.includes('<link'));   // no external CSS
  assert.ok(!/src="https?:/.test(html)); // no external scripts/images
});

test('renderHtml escapes HTML in finding fields (no injection via finding text)', () => {
  const evil = [{ ...findings[0], title: '<script>alert(1)</script>' }];
  const html = renderHtml({ findings: evil, meta: { runId: 'R', target: 't' } });
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(html.includes('&lt;script&gt;'));
});

test('findingsToSarif emits a valid-shaped SARIF doc with security-severity', () => {
  const sarif = findingsToSarif(findings);
  assert.equal(sarif.version, '2.1.0');
  const res = sarif.runs[0].results[0];
  assert.equal(res.ruleId, 'CWE-89');
  assert.ok(sarif.runs[0].tool.driver.rules[0].properties['security-severity']);
});

test('CLI writes report.html and report.sarif', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sec-report-'));
  writeFileSync(join(dir, 'findings.json'), JSON.stringify({ findings }));
  writeFileSync(join(dir, 'run.json'), JSON.stringify({ runId: 'RUN-1', target: '/repo' }));
  const { execFileSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const script = fileURLToPath(new URL('./render-report.mjs', import.meta.url));
  execFileSync('node', [script, dir]);
  assert.ok(existsSync(join(dir, 'report.html')));
  assert.ok(existsSync(join(dir, 'report.sarif')));
});
