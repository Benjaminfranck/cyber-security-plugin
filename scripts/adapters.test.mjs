import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parse as parseOpengrep } from './adapters/opengrep.mjs';
import { parse as parseGitleaks } from './adapters/gitleaks.mjs';

const ctx = { runId: 'RUN-1' };

test('opengrep adapter: SARIF → injection findings', () => {
  const sarif = { runs: [{ tool: { driver: { name: 'opengrep', rules: [
    { id: 'r', properties: { 'security-severity': '8.0', tags: ['external/cwe/cwe-89'] } }
  ] } }, results: [{ ruleId: 'r', message: { text: 'x' }, level: 'error',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'a.ts' }, region: { startLine: 1, snippet: { text: 'q' } } } }] }] }] };
  const fs = parseOpengrep(JSON.stringify(sarif), ctx);
  assert.equal(fs[0].source, 'opengrep');
  assert.equal(fs[0].cwe, 'CWE-89');
  assert.ok(fs[0].location.file === 'a.ts');
});

test('gitleaks adapter: SARIF → secrets finding with masked secret', () => {
  const sarif = { runs: [{ tool: { driver: { name: 'gitleaks', rules: [
    { id: 'aws-key', properties: { tags: ['external/cwe/cwe-798'] } }
  ] } }, results: [{ ruleId: 'aws-key', message: { text: 'AWS key' }, level: 'error',
    properties: { secret: 'AKIAIOSFODNN7EXAMPLE' },
    locations: [{ physicalLocation: { artifactLocation: { uri: '.env' }, region: { startLine: 3 } } }] }] }] };
  const fs = parseGitleaks(JSON.stringify(sarif), ctx);
  assert.equal(fs[0].category, 'secrets');
  assert.equal(fs[0].cwe, 'CWE-798');
  assert.ok(/AKIA\*+/.test(fs[0].evidence.secretMasked));
  assert.ok(!JSON.stringify(fs[0]).includes('FODNN7EXAMPLE')); // raw secret never stored
});
