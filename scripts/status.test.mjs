import { test } from 'node:test';
import assert from 'node:assert/strict';
import { digest } from './status.mjs';

const findings = [
  { id: 'a', category: 'injection', severity: 'critical', status: 'open', scores: { bucket: 'P0' } },
  { id: 'b', category: 'auth', severity: 'high', status: 'fixed', scores: { bucket: 'P1' } },
  { id: 'c', category: 'secrets', severity: 'critical', status: 'open', scores: { bucket: 'P0' } },
  { id: 'd', category: 'config', severity: 'low', status: 'blocked', scores: { bucket: 'P3' } }
];

test('digest tallies by bucket, status, severity', () => {
  const d = digest({ findings });
  assert.equal(d.total, 4);
  assert.equal(d.byBucket.P0, 2);
  assert.equal(d.byStatus.open, 2);
  assert.equal(d.byStatus.fixed, 1);
  assert.equal(d.byStatus.blocked, 1);
  assert.equal(d.bySeverity.critical, 2);
});

test('openCount counts only open findings', () => {
  assert.equal(digest({ findings }).openCount, 2);
});

test('suggestedNext: fix when open P0/P1 exist', () => {
  assert.match(digest({ findings }).suggestedNext, /sec:fix/);
});

test('suggestedNext: scan when no findings', () => {
  assert.match(digest({ findings: [] }).suggestedNext, /sec:scan/);
});
