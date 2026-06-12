import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { scanIac, scanCi } from '../../scripts/nhi-inventory.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

test('nhi-inventory flags the over-broad IAM policy and the static access key in terraform', () => {
  const tf = readFileSync(join(HERE, 'terraform/main.tf'), 'utf8');
  const fs = scanIac(tf, 'terraform/main.tf', { runId: 'RUN-NHI' });
  assert.ok(fs.some(f => /over.?priv|Action:\*|NHI5/i.test(f.title)), 'should flag wildcard IAM');
  assert.ok(fs.some(f => f.nhi.credentialType === 'static-key'), 'should flag static access key');
});

test('nhi-inventory flags write-all and the hardcoded key in the CI workflow', () => {
  const yml = readFileSync(join(HERE, '.github/workflows/deploy.yml'), 'utf8');
  const fs = scanCi(yml, '.github/workflows/deploy.yml', { runId: 'RUN-NHI' });
  assert.ok(fs.some(f => /write-all|permission/i.test(f.title)));
  assert.ok(fs.some(f => f.cwe === 'CWE-798'));
});
