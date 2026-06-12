import { maskSecret } from './gitleaks.mjs';

export function parse(raw, ctx = {}) {
  const lines = (raw ?? '').split('\n').map(l => l.trim()).filter(Boolean);
  const out = [];
  let n = 0;
  for (const line of lines) {
    let d;
    try { d = JSON.parse(line); } catch { continue; }
    if (!d.DetectorName) continue;
    const fsmeta = d.SourceMetadata?.Data?.Filesystem ?? d.SourceMetadata?.Data?.Git ?? {};
    const file = fsmeta.file ?? null;
    const verified = d.Verified === true;
    out.push({
      id: `${ctx.runId}-trufflehog-${String(++n).padStart(3, '0')}`,
      source: 'trufflehog', category: 'secrets', cwe: 'CWE-798',
      severity: verified ? 'critical' : 'high',
      confidence: verified ? 0.99 : 0.6,
      title: `${d.DetectorName} secret${verified ? ' (verified live)' : ''}`,
      description: verified ? 'Secret confirmed valid against the provider API.' : 'Candidate secret (unverified).',
      location: file ? { file, line: fsmeta.line ?? null } : { file: 'unknown', line: null },
      evidence: { secretMasked: maskSecret(d.Raw) },
      scores: {},
      verified,
      verification: verified ? { method: 'trusted', verdict: 'confirmed', reason: 'TruffleHog live verification' } : undefined,
      fingerprint: `trufflehog:${d.DetectorName}:${file}:${fsmeta.line ?? ''}`,
      fix: { recommendation: 'Revoke and rotate the credential; remove it from the repo and history; store in a secrets manager.' }
    });
  }
  return out;
}
