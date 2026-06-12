import { sarifToFindings } from './sarif.mjs';

// nuclei emits SARIF; we relabel as dynamic findings and lift the matched URL into endpoint.
export function parse(raw, ctx = {}) {
  const sarif = JSON.parse(raw);
  return sarifToFindings(sarif, {
    source: 'nuclei', category: 'dynamic', runId: ctx.runId, worker: 'nuclei', defaultCwe: 'CWE-200',
    enrich: (f) => {
      const url = f.location?.file;        // nuclei puts the matched URL in the artifact location
      return {
        ...f, category: 'dynamic',
        endpoint: url ? { url, method: 'GET' } : undefined,
        location: undefined,
        evidence: { request: url ? `GET ${url}` : 'nuclei template match', response: f.description || f.title, scannerRef: f.evidence?.scannerRef }
      };
    }
  });
}
