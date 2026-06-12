import { sarifToFindings } from './sarif.mjs';

export function maskSecret(s) {
  if (!s || s.length < 8) return '****';
  return s.slice(0, 4) + '*'.repeat(Math.max(4, s.length - 4));
}

export function parse(raw, ctx = {}) {
  const sarif = JSON.parse(raw);
  const base = sarifToFindings(sarif, { source: 'gitleaks', category: 'secrets', runId: ctx.runId, worker: 'gitleaks', defaultCwe: 'CWE-798' });
  // Move the raw secret (from result.properties.secret) into a masked field; never persist it raw.
  const results = (sarif.runs ?? []).flatMap(r => r.results ?? []);
  return base.map((f, i) => {
    const rawSecret = results[i]?.properties?.secret;
    return { ...f, category: 'secrets', cwe: f.cwe ?? 'CWE-798',
      evidence: { ...f.evidence, secretMasked: maskSecret(rawSecret), snippet: undefined } };
  });
}
