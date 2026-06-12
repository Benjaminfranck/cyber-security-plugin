import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parse } from './trufflehog.mjs';

const ndjson = [
  JSON.stringify({ DetectorName: 'AWS', Verified: true, Raw: 'AKIAIOSFODNN7EXAMPLE',
    SourceMetadata: { Data: { Filesystem: { file: 'config.js', line: 12 } } } }),
  JSON.stringify({ DetectorName: 'Slack', Verified: false, Raw: 'xoxb-FAKE-FAKE',
    SourceMetadata: { Data: { Filesystem: { file: 'notes.md', line: 3 } } } })
].join('\n');

test('verified secret → confirmed, trusted, critical', () => {
  const fs = parse(ndjson, { runId: 'RUN-1' });
  const verified = fs.find(f => f.title.includes('AWS'));
  assert.equal(verified.category, 'secrets');
  assert.equal(verified.severity, 'critical');
  assert.equal(verified.verified, true);
  assert.equal(verified.verification.method, 'trusted');
  assert.ok(!JSON.stringify(verified).includes('FODNN7EXAMPLE'));
});

test('unverified secret → high, not auto-confirmed', () => {
  const fs = parse(ndjson, { runId: 'RUN-1' });
  const unv = fs.find(f => f.title.includes('Slack'));
  assert.equal(unv.verified, false);
  assert.equal(unv.severity, 'high');
});

test('empty / blank input yields no findings', () => {
  assert.deepEqual(parse('', { runId: 'RUN-1' }), []);
});
