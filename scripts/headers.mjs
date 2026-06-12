// Security-header + cookie-flag checklist → dynamic findings. Zero dependencies.
import { pathToFileURL } from 'node:url';
import process from 'node:process';

const lower = (h) => Object.fromEntries(Object.entries(h ?? {}).map(([k, v]) => [k.toLowerCase(), v]));

// [headerName, cwe, severity, why]
const REQUIRED = [
  ['strict-transport-security', 'CWE-319', 'medium', 'No HSTS: connection can be downgraded to HTTP (MITM).'],
  ['content-security-policy', 'CWE-1021', 'medium', 'No Content-Security-Policy: weaker XSS/clickjacking defense-in-depth.'],
  ['x-content-type-options', 'CWE-16', 'low', 'Missing X-Content-Type-Options: nosniff — MIME-sniffing risk.'],
  ['x-frame-options', 'CWE-1021', 'low', 'Missing X-Frame-Options / frame-ancestors — clickjacking risk.'],
  ['referrer-policy', 'CWE-200', 'low', 'Missing Referrer-Policy — referrer may leak sensitive URLs.']
];

function findingBase(id, cwe, severity, title, ctx) {
  return {
    id, source: 'headers', category: 'dynamic', cwe, severity, confidence: 0.95,
    title, description: title,
    endpoint: { url: ctx.url, method: 'GET' },
    evidence: { request: `GET ${ctx.url}`, response: 'response headers inspected' },
    scores: { exposure: 'internet' },
    fix: { recommendation: `Set the ${title.split(':')[0]} header appropriately at the app/edge.` }
  };
}

export function checkHeaders({ headers, cookies } = {}, ctx = {}) {
  const h = lower(headers);
  const out = [];
  let n = 0;
  const id = () => `${ctx.runId}-headers-${String(++n).padStart(3, '0')}`;
  // X-Frame-Options is satisfied by a CSP frame-ancestors directive too.
  const csp = h['content-security-policy'] ?? '';
  for (const [name, cwe, severity, why] of REQUIRED) {
    if (name === 'x-frame-options' && /frame-ancestors/i.test(csp)) continue;
    if (!h[name]) out.push(findingBase(id(), cwe, severity, `${name}: missing — ${why}`, ctx));
  }
  for (const c of cookies ?? []) {
    const flags = c.toLowerCase();
    const missing = [];
    if (!/;\s*httponly/.test(flags)) missing.push('HttpOnly');
    if (!/;\s*secure/.test(flags)) missing.push('Secure');
    if (!/;\s*samesite/.test(flags)) missing.push('SameSite');
    if (missing.length) {
      const cname = c.split('=')[0];
      const f = findingBase(id(), 'CWE-1004', 'medium', `Cookie ${cname} missing ${missing.join('/')}`, ctx);
      out.push(f);
    }
  }
  return out;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  // usage: node headers.mjs <responseJsonFile> <runId> <url>  → prints findings JSON
  import('node:fs').then(({ readFileSync }) => {
    const [file, runId, url] = process.argv.slice(2);
    const parsed = JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(checkHeaders(parsed, { runId, url }), null, 2));
  });
}
