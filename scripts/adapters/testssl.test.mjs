import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parse } from './testssl.mjs';

const json = JSON.stringify([
  { id: 'SSLv3', severity: 'HIGH', finding: 'SSLv3 offered (deprecated protocol)', ip: 'app/1.2.3.4', port: '443' },
  { id: 'cert_expiration', severity: 'OK', finding: 'cert valid', ip: 'app/1.2.3.4', port: '443' },
  { id: 'BREACH', severity: 'MEDIUM', finding: 'potentially vulnerable to BREACH', ip: 'app/1.2.3.4', port: '443' },
  { id: 'scanProblem', severity: 'INFO', finding: 'scan complete' }
]);

test('maps non-OK/INFO records to dynamic findings with severity', () => {
  const fs = parse(json, { runId: 'RUN-1', url: 'https://app:443' });
  assert.equal(fs.length, 2); // SSLv3 + BREACH; OK and INFO dropped
  assert.equal(fs[0].category, 'dynamic');
  assert.equal(fs[0].source, 'testssl');
  assert.ok(fs[0].severity === 'high');
  assert.ok(fs[0].cwe.startsWith('CWE-'));
  assert.ok(fs[0].endpoint.url);
});

test('empty / all-OK input yields no findings', () => {
  assert.deepEqual(parse(JSON.stringify([{ id: 'x', severity: 'OK', finding: 'fine' }]), { runId: 'R' }), []);
  assert.deepEqual(parse('', { runId: 'R' }), []);
});
