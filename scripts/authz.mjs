// Authorization gate for live testing. Zero dependencies. Enforced in code, not prompts.
import { pathToFileURL } from 'node:url';
import process from 'node:process';

export function sameOrigin(allowed, target) {
  try {
    const a = new URL(allowed), t = new URL(target);
    return a.protocol === t.protocol && a.hostname === t.hostname && (a.port || '') === (t.port || '');
  } catch { return false; }
}

export function isAuthorized(targetUrl, auth) {
  if (!auth || !Array.isArray(auth.allowedOrigins) || auth.allowedOrigins.length === 0) {
    return { ok: false, reason: 'no authorization block / no allowedOrigins configured' };
  }
  let url;
  try { url = new URL(targetUrl); } catch { return { ok: false, reason: `unparseable target URL: ${targetUrl}` }; }
  const originOk = auth.allowedOrigins.some(o => sameOrigin(o, targetUrl));
  if (!originOk) return { ok: false, reason: `origin not in allowedOrigins: ${url.origin}` };
  for (const p of auth.prohibitedPaths ?? []) {
    if (url.pathname === p || url.pathname.startsWith(p.endsWith('/') ? p : p + '/')) {
      return { ok: false, reason: `prohibited path: ${p}` };
    }
  }
  return { ok: true, reason: 'authorized' };
}

export function assertAuthorized(targetUrl, auth) {
  const r = isAuthorized(targetUrl, auth);
  if (!r.ok) throw new Error(`target not authorized: ${r.reason}`);
  return true;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  // usage: node authz.mjs <targetUrl> <sec.config.json path> — exit 0 if authorized, 1 otherwise (prints reason)
  import('node:fs').then(({ readFileSync }) => {
    const [target, cfgPath] = process.argv.slice(2);
    let auth = null;
    try { auth = JSON.parse(readFileSync(cfgPath, 'utf8')).authorization; } catch {}
    const r = isAuthorized(target, auth);
    console.log(r.reason);
    process.exit(r.ok ? 0 : 1);
  });
}
