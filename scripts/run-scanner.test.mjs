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

test('normalize dispatches nuclei and testssl', () => {
  const nucSarif = JSON.stringify({ runs: [{ tool: { driver: { name: 'nuclei', rules: [{ id: 'r', properties: { 'security-severity': '7', tags: ['external/cwe/cwe-200'] } }] } }, results: [{ ruleId: 'r', message: { text: 'x' }, level: 'error', locations: [{ physicalLocation: { artifactLocation: { uri: 'http://app/x' }, region: { startLine: 1 } } }] }] }] });
  assert.equal(normalize('nuclei', nucSarif, { runId: 'R' })[0].source, 'nuclei');
  const tssl = JSON.stringify([{ id: 'SSLv3', severity: 'HIGH', finding: 'bad' }]);
  assert.equal(normalize('testssl', tssl, { runId: 'R' })[0].source, 'testssl');
});
