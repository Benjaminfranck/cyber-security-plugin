import { test } from 'node:test';
import assert from 'node:assert/strict';
import { reachFactor, exploitabilityHeuristic, computePriority, bucket, scoreFinding } from './score.mjs';
import { stalenessMultiplier } from './score.mjs';

test('reachFactor maps reachability to weights', () => {
  assert.equal(reachFactor('reachable'), 1.0);
  assert.equal(reachFactor('conditionally_reachable'), 0.6);
  assert.equal(reachFactor('unknown'), 0.4);
  assert.equal(reachFactor('unreachable'), 0.05);
  assert.equal(reachFactor(undefined), 0.4); // default unknown
});

test('exploitabilityHeuristic: internet + attacker-controlled is high', () => {
  assert.ok(exploitabilityHeuristic({ exposure: 'internet', attackerControlled: true }) >= 0.9);
});

test('exploitabilityHeuristic: internal is lower', () => {
  assert.ok(exploitabilityHeuristic({ exposure: 'internal' }) <= 0.4);
});

test('computePriority: CVE-backed high CVSS + very high EPSS + reachable is P0-ish', () => {
  // EPSS 0.9 = near-certain exploitation (top ~1% of CVEs); only this tier reaches P0 without KEV.
  const p = computePriority({ cvss: 9.0, epss: 0.9, reachability: 'reachable' });
  assert.ok(p >= 8, `expected >=8, got ${p}`);
});

test('KEV override floors priority at 9.0', () => {
  const p = computePriority({ cvss: 3.0, epss: 0.01, reachability: 'unreachable', kev: true });
  assert.ok(p >= 9.0);
});

test('unreachable non-KEV caps at 2.0', () => {
  const p = computePriority({ cvss: 9.5, epss: 0.9, reachability: 'unreachable', kev: false });
  assert.ok(p <= 2.0);
});

test('first-party (no epss/cvss) uses heuristic + severity', () => {
  const p = computePriority({ severity: 'critical', exposure: 'internet', attackerControlled: true, reachability: 'reachable' });
  assert.ok(p >= 5, `expected meaningful priority, got ${p}`);
});

test('bucket thresholds', () => {
  assert.equal(bucket(8), 'P0');
  assert.equal(bucket(5), 'P1');
  assert.equal(bucket(2), 'P2');
  assert.equal(bucket(1.9), 'P3');
});

test('scoreFinding writes scores.priority and scores.bucket', () => {
  const f = { severity: 'high', scores: { cvss: 8.7, epss: 0.42, reachability: 'reachable' } };
  const out = scoreFinding(f);
  assert.ok(typeof out.scores.priority === 'number');
  assert.ok(['P0','P1','P2','P3'].includes(out.scores.bucket));
});

test('stalenessMultiplier: fresh identity = 1.0', () => {
  assert.equal(stalenessMultiplier({ ageDays: 5, lastUsedDays: 1 }), 1.0);
});

test('stalenessMultiplier: very old/idle = 1.5 (capped)', () => {
  assert.equal(stalenessMultiplier({ ageDays: 800, lastUsedDays: 400 }), 1.5);
});

test('stalenessMultiplier: no nhi data = 1.0', () => {
  assert.equal(stalenessMultiplier(undefined), 1.0);
  assert.equal(stalenessMultiplier({}), 1.0);
});

test('scoreFinding applies staleness to an nhi finding (stale outranks fresh)', () => {
  const fresh = scoreFinding({ category: 'nhi', severity: 'high', scores: { exposure: 'internet' }, attackerControlled: true, nhi: { ageDays: 1, lastUsedDays: 1 } });
  const stale = scoreFinding({ category: 'nhi', severity: 'high', scores: { exposure: 'internet' }, attackerControlled: true, nhi: { ageDays: 700, lastUsedDays: 200 } });
  assert.ok(stale.scores.priority > fresh.scores.priority);
});

test('app-sec finding with no explicit exposure/reachability is not buried (defaults applied)', () => {
  // A traced, attacker-facing critical injection must NOT collapse to P3 just because the
  // hunter omitted exposure/reachability. Regression for the "everything is P3" bug.
  const out = scoreFinding({ category: 'injection', source: 'agent-injection', severity: 'critical', scores: {} });
  assert.ok(out.scores.priority >= 5, `expected >=5 (P1+), got ${out.scores.priority}`);
  assert.equal(out.scores.exposure, 'internet');
  assert.equal(out.scores.reachability, 'reachable');
});

test('dependency (CVE) finding is NOT auto-defaulted to internet/reachable', () => {
  const out = scoreFinding({ category: 'deps', cve: 'CVE-2020-1', severity: 'high', scores: { reachability: 'unknown' } });
  assert.equal(out.scores.reachability, 'unknown'); // stays as set; EPSS/KEV govern deps
});
