import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validateFinding, dedupeKey, mergeFindings, SEVERITIES, CATEGORIES } from './findings.mjs';

// Minimal valid static finding (scanner-style: location + scannerRef)
const staticBase = {
  id: 'RUN-X-opengrep-001', source: 'opengrep', category: 'injection',
  cwe: 'CWE-89', severity: 'high', confidence: 0.9,
  title: 'SQL injection in user lookup',
  location: { file: 'src/api/user.ts', line: 42 },
  evidence: { scannerRef: 'raw/opengrep.sarif#abc' }
};

// Minimal valid agent finding (needs exploit_scenario + snippet/scannerRef)
const agentBase = {
  id: 'RUN-X-agent-auth-001', source: 'agent-auth', category: 'auth',
  cwe: 'CWE-862', severity: 'critical', confidence: 0.85,
  title: 'Missing authorization on admin route',
  exploit_scenario: 'Any logged-in user can GET /admin/users and read all records.',
  location: { file: 'src/routes/admin.ts', line: 10 },
  evidence: { snippet: "router.get('/admin/users', listUsers)" }
};

test('valid scanner finding passes', () => {
  assert.equal(validateFinding(staticBase).valid, true);
});

test('valid agent finding passes', () => {
  assert.equal(validateFinding(agentBase).valid, true);
});

test('missing cwe fails', () => {
  const r = validateFinding({ ...staticBase, cwe: undefined });
  assert.equal(r.valid, false);
  assert.ok(r.errors.some(e => e.includes('cwe')));
});

test('invalid category / severity fail', () => {
  assert.equal(validateFinding({ ...staticBase, category: 'vibes' }).valid, false);
  assert.equal(validateFinding({ ...staticBase, severity: 'mega' }).valid, false);
});

test('evidence rule: static finding without location fails', () => {
  const r = validateFinding({ ...staticBase, location: undefined });
  assert.equal(r.valid, false);
  assert.ok(r.errors.some(e => e.includes('evidence')));
});

test('evidence rule: static finding without snippet AND scannerRef fails', () => {
  const r = validateFinding({ ...staticBase, evidence: {} });
  assert.equal(r.valid, false);
});

test('evidence rule: secrets finding needs secretMasked', () => {
  const sec = { ...staticBase, source: 'gitleaks', category: 'secrets', cwe: 'CWE-798',
    evidence: { secretMasked: 'AKIA****' } };
  assert.equal(validateFinding(sec).valid, true);
  assert.equal(validateFinding({ ...sec, evidence: {} }).valid, false);
});

test('evidence rule: agent finding without exploit_scenario fails', () => {
  const r = validateFinding({ ...agentBase, exploit_scenario: undefined });
  assert.equal(r.valid, false);
  assert.ok(r.errors.some(e => e.includes('exploit_scenario')));
});

test('dedupeKey is stable for same file+line+cwe', () => {
  assert.equal(dedupeKey(staticBase), dedupeKey({ ...staticBase, id: 'other', title: 'paraphrased' }));
});

test('merge dedupes, keeps worst severity, boosts confidence on scanner+agent overlap', () => {
  const scanner = { ...staticBase, severity: 'medium', confidence: 0.9 };
  const agent = { ...agentBase, category: 'injection', cwe: 'CWE-89',
    location: { file: 'src/api/user.ts', line: 44 }, severity: 'high', confidence: 0.7 };
  const { findings, dropped } = mergeFindings([[scanner], [agent]]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'high');
  assert.ok(findings[0].confidence >= 0.9); // boosted: both a scanner and an agent agree
  assert.equal(dropped.length, 0);
});

test('merge drops invalid findings into dropped[] with errors', () => {
  const bad = { id: 'b1', source: 'opengrep', category: 'injection', severity: 'high', title: 'x' }; // no cwe/location/evidence
  const { findings, dropped } = mergeFindings([[bad]]);
  assert.equal(findings.length, 0);
  assert.equal(dropped.length, 1);
  assert.equal(dropped[0].id, 'b1');
});

test('merge forces verified=false / status=open from producers', () => {
  const sneaky = { ...staticBase, verified: true, status: 'fixed' };
  const { findings } = mergeFindings([[sneaky]]);
  assert.equal(findings[0].verified, false);
  assert.equal(findings[0].status, 'open');
});

test('CATEGORIES and SEVERITIES are exported arrays', () => {
  assert.ok(Array.isArray(CATEGORIES) && CATEGORIES.includes('injection'));
  assert.ok(SEVERITIES[0] === 'critical');
});
