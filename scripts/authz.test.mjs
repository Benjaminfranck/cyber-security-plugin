import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sameOrigin, isAuthorized, assertAuthorized } from './authz.mjs';

const auth = {
  allowedOrigins: ['http://localhost:3000', 'https://staging.myapp.com'],
  prohibitedPaths: ['/admin/billing']
};

test('sameOrigin compares scheme+host+port', () => {
  assert.equal(sameOrigin('http://localhost:3000', 'http://localhost:3000/path?q=1'), true);
  assert.equal(sameOrigin('http://localhost:3000', 'https://localhost:3000'), false); // scheme differs
  assert.equal(sameOrigin('http://localhost:3000', 'http://localhost:3001'), false);  // port differs
});

test('isAuthorized: allowed origin passes, others fail', () => {
  assert.equal(isAuthorized('http://localhost:3000/api/users', auth).ok, true);
  assert.equal(isAuthorized('https://evil.com/x', auth).ok, false);
});

test('isAuthorized: prohibited path is refused even on an allowed origin', () => {
  const r = isAuthorized('http://localhost:3000/admin/billing', auth);
  assert.equal(r.ok, false);
  assert.match(r.reason, /prohibited/i);
});

test('isAuthorized: null/empty authorization blocks everything', () => {
  assert.equal(isAuthorized('http://localhost:3000/', null).ok, false);
  assert.equal(isAuthorized('http://localhost:3000/', { allowedOrigins: [] }).ok, false);
});

test('assertAuthorized throws on an unauthorized target', () => {
  assert.throws(() => assertAuthorized('https://evil.com', auth), /not authorized/i);
  assert.doesNotThrow(() => assertAuthorized('http://localhost:3000/ok', auth));
});
