import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cweInfo, enrichFinding } from './enrich.mjs';
import { cweToNhi } from './enrich.mjs';

test('cweInfo returns owasp + top25 for a known CWE', () => {
  const info = cweInfo('CWE-89');
  assert.deepEqual(info.owasp, ['A05:2025']);
  assert.equal(info.top25, 2);
});

test('cweInfo returns empty owasp for unknown CWE (no crash)', () => {
  const info = cweInfo('CWE-99999');
  assert.deepEqual(info.owasp, []);
});

test('enrichFinding fills owasp + cwe_top25_rank from cwe', () => {
  const f = { cwe: 'CWE-89', scores: {} };
  const out = enrichFinding(f, { epssCache: {}, kevSet: new Set() });
  assert.deepEqual(out.owasp, ['A05:2025']);
  assert.equal(out.cwe_top25_rank, 2);
});

test('enrichFinding sets kev=true when cve is in the KEV set', () => {
  const f = { cwe: 'CWE-1395', cve: 'CVE-2024-1234', scores: {} };
  const out = enrichFinding(f, { epssCache: { 'CVE-2024-1234': { epss: 0.4, percentile: 0.95 } }, kevSet: new Set(['CVE-2024-1234']) });
  assert.equal(out.scores.kev, true);
  assert.equal(out.scores.epss, 0.4);
});

test('enrichFinding leaves epss/kev null for first-party finding (no cve)', () => {
  const f = { cwe: 'CWE-862', scores: {} };
  const out = enrichFinding(f, { epssCache: {}, kevSet: new Set() });
  assert.equal(out.scores.epss ?? null, null);
  assert.equal(out.scores.kev ?? false, false);
});

test('cweToNhi maps hardcoded-credentials CWE to NHI2 (Secret Leakage)', () => {
  assert.deepEqual(cweToNhi('CWE-798'), ['NHI2']);
});

test('cweToNhi returns [] for an unmapped CWE', () => {
  assert.deepEqual(cweToNhi('CWE-79'), []);
});

test('enrichFinding adds NHI owasp codes for an nhi-category finding', () => {
  const f = { cwe: 'CWE-798', category: 'nhi', scores: {} };
  const out = enrichFinding(f, { epssCache: {}, kevSet: new Set() });
  assert.ok(out.owasp.includes('NHI2'));
});
