import { sarifToFindings } from './sarif.mjs';

export function parse(raw, ctx = {}) {
  const sarif = JSON.parse(raw);
  const base = sarifToFindings(sarif, { source: 'trivy', category: 'config', runId: ctx.runId, worker: 'trivy', defaultCwe: 'CWE-16' });
  return base.map(f => {
    // Trivy vuln findings carry a CVE in the rule id; misconfig findings (AVD-…) are config.
    const isVuln = /^(CVE|GHSA)-/.test(f.title) || /CVE-\d{4}-\d+/.test(f.fingerprint);
    const cve = (/(CVE-\d{4}-\d+)/.exec(f.title) || /(CVE-\d{4}-\d+)/.exec(f.fingerprint) || [])[1];
    return isVuln
      ? { ...f, category: 'deps', cwe: f.cwe === 'CWE-16' ? 'CWE-1395' : f.cwe, cve: cve ?? f.cve }
      : { ...f, category: 'config' };
  });
}
