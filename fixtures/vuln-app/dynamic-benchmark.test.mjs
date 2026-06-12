import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
import { checkHeaders } from '../../scripts/headers.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const PORT = 4599;
let server;

before(async () => {
  server = spawn('node', [join(HERE, 'server.js')], { env: { ...process.env, PORT: String(PORT) }, stdio: 'ignore' });
  await new Promise(r => setTimeout(r, 500)); // let it bind
});
after(() => server?.kill());

test('the running fixture serves no security headers and an insecure cookie', async () => {
  const res = await fetch(`http://localhost:${PORT}/`);
  const headers = Object.fromEntries(res.headers.entries());
  const cookies = [res.headers.get('set-cookie')].filter(Boolean);
  const findings = checkHeaders({ headers, cookies }, { runId: 'RUN-DYN', url: `http://localhost:${PORT}/` });
  // expect: missing HSTS, CSP, X-CTO, X-Frame-Options, Referrer-Policy (5) + insecure cookie (1)
  assert.ok(findings.length >= 5, `expected ≥5 header/cookie findings, got ${findings.length}`);
  assert.ok(findings.some(f => f.cwe === 'CWE-1004'), 'should flag the insecure cookie');
});

test('the exposed /.env endpoint serves secret-shaped content', async () => {
  const res = await fetch(`http://localhost:${PORT}/.env`);
  const body = await res.text();
  assert.match(body, /SECRET|PASSWORD/);
});
