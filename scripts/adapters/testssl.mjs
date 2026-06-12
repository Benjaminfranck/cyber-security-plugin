// testssl.sh JSON → sec dynamic findings. Zero dependencies.
const SEV = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', WARN: 'low' };

export function parse(raw, ctx = {}) {
  if (!raw || !raw.trim()) return [];
  let rows;
  try { rows = JSON.parse(raw); } catch { return []; }
  if (!Array.isArray(rows)) return [];
  const out = [];
  let n = 0;
  for (const r of rows) {
    const sev = SEV[(r.severity || '').toUpperCase()];
    if (!sev) continue; // OK / INFO / DEBUG dropped
    out.push({
      id: `${ctx.runId}-testssl-${String(++n).padStart(3, '0')}`,
      source: 'testssl', category: 'dynamic', cwe: 'CWE-326', // inadequate encryption strength
      severity: sev, confidence: 0.9,
      title: `TLS: ${r.id} — ${r.finding}`,
      description: r.finding ?? r.id,
      endpoint: { url: ctx.url ?? (r.ip ? `https://${r.ip}:${r.port ?? 443}` : 'unknown'), method: 'TLS' },
      evidence: { request: `TLS handshake to ${ctx.url ?? r.ip}`, response: r.finding ?? r.id },
      scores: { exposure: 'internet' },
      fingerprint: `testssl:${r.id}:${r.ip ?? ''}`,
      fix: { recommendation: 'Disable the weak protocol/cipher; follow the Mozilla "intermediate" TLS profile.' }
    });
  }
  return out;
}
