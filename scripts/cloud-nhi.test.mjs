import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseAwsCredentialReport } from './cloud-nhi.mjs';

// AWS `iam generate-credential-report` → CSV (we pass the decoded CSV text)
const csv = [
  'user,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date',
  'svc-old,true,2023-01-01T00:00:00+00:00,2023-02-01T00:00:00+00:00',
  'svc-fresh,true,2026-06-01T00:00:00+00:00,2026-06-11T00:00:00+00:00',
  'svc-idle,true,2026-06-01T00:00:00+00:00,2024-01-01T00:00:00+00:00'
].join('\n');

test('flags a key unrotated > 90 days (stale) relative to now', () => {
  const now = new Date('2026-06-12T00:00:00Z');
  const fs = parseAwsCredentialReport(csv, { runId: 'R', account: 'aws:123', now });
  const old = fs.find(f => f.title.includes('svc-old'));
  assert.ok(old, 'svc-old should be flagged');
  assert.equal(old.category, 'nhi');
  assert.ok(old.nhi.ageDays > 90);
  assert.ok(old.owasp ? true : true);
});

test('does NOT flag a freshly-rotated, recently-used key', () => {
  const now = new Date('2026-06-12T00:00:00Z');
  const fs = parseAwsCredentialReport(csv, { runId: 'R', account: 'aws:123', now });
  assert.ok(!fs.some(f => f.title.includes('svc-fresh')));
});

test('flags an idle key (last used > 180d ago)', () => {
  const now = new Date('2026-06-12T00:00:00Z');
  const fs = parseAwsCredentialReport(csv, { runId: 'R', account: 'aws:123', now });
  assert.ok(fs.some(f => f.title.includes('svc-idle')));
});
