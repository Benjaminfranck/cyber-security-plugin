import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sarifToFindings, severityFromSarif, cweFromRule } from './sarif.mjs';

const sarif = {
  runs: [{
    tool: { driver: { name: 'opengrep', rules: [
      { id: 'sql-injection', properties: { 'security-severity': '8.8', tags: ['external/cwe/cwe-89'] },
        help: { text: 'Use parameterized queries.' } }
    ] } },
    results: [{
      ruleId: 'sql-injection',
      message: { text: 'Detected SQL string concatenation.' },
      level: 'error',
      partialFingerprints: { primaryLocationLineHash: 'deadbeef' },
      locations: [{ physicalLocation: {
        artifactLocation: { uri: 'src/db.ts' },
        region: { startLine: 42, snippet: { text: 'db.query("..."+id)' } }
      } }]
    }]
  }]
};

test('severityFromSarif maps security-severity number to bucket', () => {
  assert.equal(severityFromSarif({ 'security-severity': '9.1' }, 'warning'), 'critical');
  assert.equal(severityFromSarif({ 'security-severity': '7.5' }, 'note'), 'high');
  assert.equal(severityFromSarif({ 'security-severity': '5.0' }, 'note'), 'medium');
  assert.equal(severityFromSarif({}, 'error'), 'high');   // falls back to level
  assert.equal(severityFromSarif({}, 'note'), 'low');
});

test('cweFromRule reads external/cwe tag', () => {
  assert.equal(cweFromRule({ properties: { tags: ['external/cwe/cwe-89'] } }), 'CWE-89');
});

test('sarifToFindings produces a schema-shaped finding', () => {
  const fs = sarifToFindings(sarif, { source: 'opengrep', category: 'injection', runId: 'RUN-1', worker: 'opengrep' });
  assert.equal(fs.length, 1);
  const f = fs[0];
  assert.equal(f.source, 'opengrep');
  assert.equal(f.category, 'injection');
  assert.equal(f.cwe, 'CWE-89');
  assert.equal(f.severity, 'high');                 // security-severity 8.8 → high band (7.0–8.9)
  assert.equal(f.location.file, 'src/db.ts');
  assert.equal(f.location.line, 42);
  assert.ok(f.evidence.scannerRef.includes('deadbeef'));
  assert.ok(f.fingerprint);
  assert.ok(f.id.startsWith('RUN-1-opengrep-'));
});
