// Enrichment: CWE→OWASP/top25 (bundled table) + EPSS/KEV (cached, best-effort). Zero deps.
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import process from 'node:process';

const HERE = dirname(fileURLToPath(import.meta.url));
const MAP = JSON.parse(readFileSync(join(HERE, '..', 'data', 'cwe-owasp-map.json'), 'utf8')).map;
const NHI_MAP = JSON.parse(readFileSync(join(HERE, '..', 'data', 'owasp-nhi-map.json'), 'utf8')).map;

export function cweToNhi(cwe) {
  return NHI_MAP[cwe] ?? [];
}

export function cweInfo(cwe) {
  const e = MAP[cwe];
  return { owasp: e?.owasp ?? [], top25: e?.top25 ?? null, name: e?.name ?? null };
}

export function enrichFinding(f, { epssCache = {}, kevSet = new Set() } = {}) {
  const info = cweInfo(f.cwe);
  const scores = { ...(f.scores ?? {}) };
  if (f.cve) {
    const e = epssCache[f.cve];
    if (e) { scores.epss = e.epss; scores.epss_percentile = e.percentile; }
    scores.kev = kevSet.has(f.cve);
  }
  const baseOwasp = f.owasp?.length ? f.owasp : info.owasp;
  const owasp = (f.category === 'nhi' || f.category === 'agent-identity')
    ? [...new Set([...baseOwasp, ...cweToNhi(f.cwe)])]
    : baseOwasp;
  return { ...f, owasp, cwe_top25_rank: info.top25, scores };
}

// --- best-effort network + cache helpers (used only by the CLI) ---
const DATA = process.env.CLAUDE_PLUGIN_DATA || join(process.env.HOME || '/tmp', '.claude/plugins/data/sec');
const CACHE_DIR = join(DATA, 'cache');
const KEV_CACHE = join(CACHE_DIR, 'kev.json');
const EPSS_CACHE = join(CACHE_DIR, 'epss.json');

function cachedKevSet() {
  return existsSync(KEV_CACHE) ? new Set(JSON.parse(readFileSync(KEV_CACHE, 'utf8')).cves) : new Set();
}

async function loadKevSet() {
  try {
    const res = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', { signal: AbortSignal.timeout(8000) });
    // A non-2xx or unexpected-shape 200 must NOT clobber a good cache — fall through to it.
    if (!res.ok) return cachedKevSet();
    const json = await res.json();
    if (!Array.isArray(json.vulnerabilities) || json.vulnerabilities.length === 0) return cachedKevSet();
    const cves = json.vulnerabilities.map(v => v.cveID).filter(Boolean);
    mkdirSync(CACHE_DIR, { recursive: true });
    writeFileSync(KEV_CACHE, JSON.stringify({ fetchedAt: new Date().toISOString(), cves }));
    return new Set(cves);
  } catch {
    return cachedKevSet();
  }
}

async function loadEpss(cves) {
  let cache = existsSync(EPSS_CACHE) ? JSON.parse(readFileSync(EPSS_CACHE, 'utf8')) : {};
  const missing = cves.filter(c => !cache[c]);
  if (missing.length) {
    try {
      // FIRST EPSS API accepts comma-separated CVEs (batch).
      const url = `https://api.first.org/data/v1/epss?cve=${missing.join(',')}`;
      const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
      if (!res.ok) return cache;
      const json = await res.json();
      if (!Array.isArray(json.data)) return cache;
      for (const row of json.data) {
        const epss = Number(row.epss), percentile = Number(row.percentile);
        if (Number.isFinite(epss)) cache[row.cve] = { epss, percentile: Number.isFinite(percentile) ? percentile : null };
      }
      mkdirSync(CACHE_DIR, { recursive: true });
      writeFileSync(EPSS_CACHE, JSON.stringify(cache));
    } catch { /* offline: use whatever cache we have */ }
  }
  return cache;
}

async function cliEnrich(runDir) {
  const file = join(runDir, 'findings.json');
  if (!existsSync(file)) { process.stderr.write(`error: ${file} not found\n`); process.exit(1); }
  const data = JSON.parse(readFileSync(file, 'utf8'));
  const cves = [...new Set((data.findings ?? []).map(f => f.cve).filter(Boolean))];
  const kevSet = await loadKevSet();
  const epssCache = cves.length ? await loadEpss(cves) : {};
  data.findings = (data.findings ?? []).map(f => enrichFinding(f, { epssCache, kevSet }));
  writeFileSync(file, JSON.stringify(data, null, 2));
  console.log(`enriched ${data.findings.length} findings (${cves.length} CVEs, KEV set ${kevSet.size})`);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const [cmd, runDir] = process.argv.slice(2).filter(a => !a.startsWith('--'));
  if (cmd === 'enrich' && runDir) cliEnrich(runDir);
  else { console.error('usage: node enrich.mjs enrich <runDir>'); process.exit(1); }
}
