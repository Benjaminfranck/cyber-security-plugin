import { sarifToFindings } from './sarif.mjs';

export function parse(raw, ctx = {}) {
  const sarif = JSON.parse(raw);
  const base = sarifToFindings(sarif, { source: 'osv', category: 'deps', runId: ctx.runId, worker: 'osv', defaultCwe: 'CWE-1395' });
  // OSV uses the CVE/GHSA id as the rule id; capture it as the CVE when it looks like one.
  return base.map(f => {
    const ruleId = f.fingerprint.split(':')[0];
    const cve = /^CVE-\d{4}-\d+$/.test(f.title) ? f.title
      : (/(CVE-\d{4}-\d+)/.exec(f.evidence?.scannerRef ?? '') || /(CVE-\d{4}-\d+)/.exec(ruleId) || [])[1];
    return { ...f, category: 'deps', cve: cve ?? f.cve, reachability: 'unknown' };
  });
}
