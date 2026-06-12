import { sarifToFindings } from './sarif.mjs';

export function maskSecret(s) {
  if (!s || s.length < 8) return '****';
  return s.slice(0, 4) + '*'.repeat(Math.max(4, s.length - 4));
}

export function parse(raw, ctx = {}) {
  const sarif = JSON.parse(raw);
  // Bind the masked secret to its own result at construction time (no positional coupling):
  // the raw secret is read from `res.properties.secret`, masked, and the raw value is never persisted.
  return sarifToFindings(sarif, {
    source: 'gitleaks', category: 'secrets', runId: ctx.runId, worker: 'gitleaks', defaultCwe: 'CWE-798',
    enrich: (f, res) => ({
      ...f, category: 'secrets', cwe: f.cwe ?? 'CWE-798',
      evidence: { ...f.evidence, secretMasked: maskSecret(res.properties?.secret), snippet: undefined }
    })
  });
}
