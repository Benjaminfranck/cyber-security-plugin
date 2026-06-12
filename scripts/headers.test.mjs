import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkHeaders } from './headers.mjs';

const ctx = { runId: 'RUN-1', url: 'https://app.example.com/' };

test('flags missing HSTS, CSP, X-Content-Type-Options', () => {
  const findings = checkHeaders({ headers: {}, cookies: [] }, ctx);
  const cwes = findings.map(f => f.title.toLowerCase());
  assert.ok(cwes.some(t => t.includes('strict-transport-security') || t.includes('hsts')));
  assert.ok(cwes.some(t => t.includes('content-security-policy') || t.includes('csp')));
  assert.ok(cwes.some(t => t.includes('x-content-type-options')));
  for (const f of findings) { assert.equal(f.category, 'dynamic'); assert.ok(f.endpoint.url); assert.ok(f.cwe); }
});

test('does NOT flag headers that are present and strong', () => {
  const strong = {
    headers: {
      'strict-transport-security': 'max-age=63072000; includeSubDomains',
      'content-security-policy': "default-src 'self'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer'
    },
    cookies: ['sid=abc; Secure; HttpOnly; SameSite=Strict']
  };
  const findings = checkHeaders(strong, ctx);
  assert.equal(findings.length, 0);
});

test('flags a cookie missing HttpOnly/Secure', () => {
  const findings = checkHeaders({ headers: { 'strict-transport-security':'max-age=1','content-security-policy':"default-src 'self'",'x-content-type-options':'nosniff','x-frame-options':'DENY','referrer-policy':'no-referrer' }, cookies: ['sid=abc; SameSite=Lax'] }, ctx);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].cwe, 'CWE-1004'); // sensitive cookie without HttpOnly
});

test('header lookups are case-insensitive', () => {
  const findings = checkHeaders({ headers: { 'Strict-Transport-Security':'max-age=1','Content-Security-Policy':"x",'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer' }, cookies: [] }, ctx);
  assert.equal(findings.length, 0);
});
