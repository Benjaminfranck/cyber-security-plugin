import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildFixPlan } from './fix-plan.mjs';

const findings = [
  { id: 'a', category: 'injection', severity: 'critical', status: 'open', verified: true, scores: { priority: 9.0, bucket: 'P0' }, title: 'SQLi' },
  { id: 'b', category: 'auth', severity: 'high', status: 'open', verified: true, scores: { priority: 7.0, bucket: 'P1' }, title: 'IDOR' },
  { id: 'c', category: 'secrets', severity: 'critical', status: 'open', verified: false, verification: { method: 'trusted' }, scores: { priority: 9.0, bucket: 'P0' }, title: 'Live AWS key' },
  { id: 'd', category: 'config', severity: 'low', status: 'open', verified: false, scores: { priority: 1.0, bucket: 'P3' }, title: 'unverified low' },
  { id: 'e', category: 'crypto', severity: 'high', status: 'fixed', verified: true, scores: { priority: 6 }, title: 'already fixed' }
];

test('candidates: open AND (verified OR trusted), ordered by priority desc', () => {
  const plan = buildFixPlan(findings);
  assert.deepEqual(plan.candidates.map(f => f.id), ['a', 'c', 'b']); // 9.0, 9.0, 7.0 ; d unverified, e fixed
});

test('auth and crypto candidates are flagged needsReview', () => {
  const plan = buildFixPlan(findings);
  const b = plan.candidates.find(f => f.id === 'b');
  assert.equal(b.needsReview, true);   // auth
  const a = plan.candidates.find(f => f.id === 'a');
  assert.equal(a.needsReview, false);  // injection
});

test('excluded lists unverified + non-open with reasons', () => {
  const plan = buildFixPlan(findings);
  assert.ok(plan.excluded.some(x => x.id === 'd' && /unverified/i.test(x.reason)));
  assert.ok(plan.excluded.some(x => x.id === 'e' && /not open|fixed/i.test(x.reason)));
});

test('--batch filter by bucket: P0 only', () => {
  const plan = buildFixPlan(findings, { batch: 'P0' });
  assert.deepEqual(plan.candidates.map(f => f.id), ['a', 'c']);
});

test('empty findings → empty plan, no crash', () => {
  const plan = buildFixPlan([]);
  assert.deepEqual(plan.candidates, []);
});
