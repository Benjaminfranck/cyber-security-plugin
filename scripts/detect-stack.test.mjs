import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { detectStack } from './detect-stack.mjs';

function fixture(files) {
  const dir = mkdtempSync(join(tmpdir(), 'sec-stack-'));
  for (const [rel, content] of Object.entries(files)) {
    const p = join(dir, rel);
    mkdirSync(join(p, '..'), { recursive: true });
    writeFileSync(p, content);
  }
  return dir;
}

test('detects node + pnpm + next', () => {
  const dir = fixture({
    'package.json': JSON.stringify({ dependencies: { next: '15.0.0' } }),
    'pnpm-lock.yaml': 'lockfileVersion: 9'
  });
  const s = detectStack(dir);
  assert.ok(s.languages.includes('javascript'));
  assert.equal(s.packageManager, 'pnpm');
  assert.ok(s.frameworks.includes('next'));
  assert.ok(s.lockfiles.includes('pnpm-lock.yaml'));
});

test('detects python + poetry', () => {
  const dir = fixture({ 'pyproject.toml': '[tool.poetry]', 'poetry.lock': '' });
  const s = detectStack(dir);
  assert.ok(s.languages.includes('python'));
  assert.equal(s.packageManager, 'poetry');
});

test('detects docker + terraform', () => {
  const dir = fixture({ 'Dockerfile': 'FROM node:20', 'main.tf': 'resource "aws_s3_bucket" "b" {}' });
  const s = detectStack(dir);
  assert.ok(s.hasDocker);
  assert.ok(s.iac.includes('terraform'));
});

test('empty dir yields empty-ish result, no crash', () => {
  const dir = fixture({});
  const s = detectStack(dir);
  assert.deepEqual(s.languages, []);
  assert.equal(s.packageManager, null);
});
