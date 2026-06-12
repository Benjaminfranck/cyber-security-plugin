import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanIac, scanCi } from './nhi-inventory.mjs';

const ctx = { runId: 'RUN-1' };

test('scanIac flags an over-broad IAM policy (Action/Resource *)', () => {
  const tf = `resource "aws_iam_policy" "p" {
    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  }`;
  const fs = scanIac(tf, 'terraform/main.tf', ctx);
  assert.ok(fs.some(f => f.cwe === 'CWE-272' || f.owasp?.includes?.('NHI5') || /over.?priv/i.test(f.title)));
  const f = fs[0];
  assert.equal(f.category, 'nhi');
  assert.equal(f.location.file, 'terraform/main.tf');
  assert.equal(f.nhi.identityType, 'iam-role');
});

test('scanIac flags a long-lived static access key', () => {
  const tf = `resource "aws_iam_access_key" "k" { user = aws_iam_user.svc.name }`;
  const fs = scanIac(tf, 'terraform/keys.tf', ctx);
  assert.ok(fs.some(f => f.nhi.credentialType === 'static-key'));
});

test('scanCi flags permissions: write-all and a hardcoded deploy key', () => {
  const yml = `name: deploy
permissions: write-all
jobs:
  d:
    steps:
      - run: deploy
        env:
          DEPLOY_KEY: "AKIAIOSFODNN7EXAMPLE"`;
  const fs = scanCi(yml, '.github/workflows/deploy.yml', ctx);
  assert.ok(fs.some(f => /write-all|permission/i.test(f.title)));
  for (const f of fs) { assert.equal(f.category, 'nhi'); assert.ok(f.cwe); }
});

test('clean IaC yields no findings', () => {
  assert.deepEqual(scanIac('resource "aws_s3_bucket" "b" {}', 'a.tf', ctx), []);
});
