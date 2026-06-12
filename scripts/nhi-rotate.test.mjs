import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findConsumers, buildRotationPlan } from './nhi-rotate.mjs';

const files = {
  'src/app.js': 'const k = process.env.STRIPE_KEY;',
  'config/prod.env': 'STRIPE_KEY=EXAMPLE_PLACEHOLDER_VALUE',
  '.github/workflows/ci.yml': 'env:\n  STRIPE_KEY: ${{ secrets.STRIPE_KEY }}',
  'README.md': 'set STRIPE_KEY in your env',
  'src/other.js': 'const x = 1;'
};

test('findConsumers locates every file referencing the secret', () => {
  const c = findConsumers('STRIPE_KEY', files);
  assert.ok(c.includes('src/app.js'));
  assert.ok(c.includes('config/prod.env'));
  assert.ok(c.includes('.github/workflows/ci.yml'));
  assert.ok(!c.includes('src/other.js'));
});

test('buildRotationPlan ranks blast radius and emits staged steps', () => {
  const plan = buildRotationPlan('STRIPE_KEY', files);
  assert.ok(plan.blastRadius >= 3);
  assert.ok(Array.isArray(plan.consumers));
  assert.ok(plan.stages.length >= 3); // dual-write/issue-new → cut over → revoke old
  assert.match(plan.stages[0].toLowerCase(), /issue|dual|new/);
  assert.match(plan.stages[plan.stages.length - 1].toLowerCase(), /revoke|disable|old/);
});

test('unknown secret → zero blast radius, plan still safe', () => {
  const plan = buildRotationPlan('NOPE', files);
  assert.equal(plan.blastRadius, 0);
});
