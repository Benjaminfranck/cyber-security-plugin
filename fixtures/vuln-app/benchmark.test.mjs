import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseGroundTruth, scoreRun } from './benchmark.mjs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';

const HERE = dirname(fileURLToPath(import.meta.url));

test('parseGroundTruth reads planted vulns and non-vulns from VULNS.md', () => {
  const gt = parseGroundTruth(join(HERE, 'VULNS.md'));
  assert.ok(gt.vulns.length >= 12);
  assert.ok(gt.nonVulns.length >= 5);
  assert.ok(gt.vulns.some(v => v.key === 'sqli' && v.cwe === 'CWE-89'));
});

test('scoreRun computes recall and FP-kill against a findings list', () => {
  const gt = { vulns: [{ key: 'sqli', cwe: 'CWE-89', file: 'src/db.js' }, { key: 'xss', cwe: 'CWE-79', file: 'src/render.js' }],
               nonVulns: [{ key: 'param-query', file: 'src/safe.js' }] };
  const findings = [
    { cwe: 'CWE-89', location: { file: 'src/db.js' } },        // catches sqli
    { cwe: 'CWE-79', location: { file: 'src/safe.js' } }        // false positive on safe.js
  ];
  const r = scoreRun(gt, findings);
  assert.equal(r.found, 1);             // sqli
  assert.equal(r.missed.length, 1);     // xss
  assert.ok(r.recall > 0 && r.recall <= 1);
  assert.equal(r.falsePositives, 1);    // the safe.js CWE-79
});
