import { test } from 'node:test';
import assert from 'node:assert/strict';
import { reachFactor, exploitabilityHeuristic, computePriority, bucket, scoreFinding } from './score.mjs';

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
