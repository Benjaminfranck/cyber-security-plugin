import { sarifToFindings } from './sarif.mjs';

// Opengrep emits Semgrep-rule categories; we map everything to 'injection' as a default
// only when the rule gives no better hint. The category-per-rule refinement lives in the
// hunters/verifier; for scanner output we use a coarse category from the CWE family.
const CWE_CATEGORY = {
  'CWE-89': 'injection', 'CWE-79': 'injection', 'CWE-78': 'injection', 'CWE-77': 'injection',
  'CWE-94': 'injection', 'CWE-22': 'injection', 'CWE-502': 'injection',
  'CWE-862': 'auth', 'CWE-863': 'auth', 'CWE-306': 'auth', 'CWE-284': 'auth', 'CWE-639': 'auth',
  'CWE-327': 'crypto', 'CWE-330': 'crypto', 'CWE-798': 'secrets',
  'CWE-200': 'exposure', 'CWE-532': 'exposure', 'CWE-16': 'config'
};

export function parse(raw, ctx = {}) {
  const sarif = JSON.parse(raw);
  const base = sarifToFindings(sarif, { source: 'opengrep', category: 'config', runId: ctx.runId, worker: 'opengrep' });
  return base.map(f => ({ ...f, category: CWE_CATEGORY[f.cwe] ?? 'config' }));
}
