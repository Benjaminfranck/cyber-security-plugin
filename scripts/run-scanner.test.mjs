import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalize } from './run-scanner.mjs';

test('normalize dispatches by tool name', () => {
  const sarif = JSON.stringify({ runs: [{ tool: { driver: { name: 'opengrep', rules: [
    { id: 'r', properties: { 'security-severity': '8', tags: ['external/cwe/cwe-89'] } } ] } },
    results: [{ ruleId: 'r', message: { text: 'x' }, level: 'error',
      locations: [{ physicalLocation: { artifactLocation: { uri: 'a.ts' }, region: { startLine: 1, snippet: { text: 'q' } } } }] }] }] });
  const fs = normalize('opengrep', sarif, { runId: 'RUN-1' });
  assert.equal(fs[0].source, 'opengrep');
});

test('normalize throws on unknown tool', () => {
  assert.throws(() => normalize('nope', '{}', { runId: 'R' }), /unknown tool/);
});
