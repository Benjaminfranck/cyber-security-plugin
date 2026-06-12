// NHI inventory + posture from IaC/CI text. Zero dependencies.
import { pathToFileURL } from 'node:url';
import process from 'node:process';

function mk(id, cwe, severity, title, file, line, nhi, ctx) {
  return {
    id, source: 'nhi-inventory', category: 'nhi', cwe, severity, confidence: 0.9,
    title, description: title,
    location: { file, line: line ?? null },
    nhi,
    evidence: { snippet: title },
    scores: { exposure: 'internet' },
    fingerprint: `nhi:${cwe}:${file}:${line ?? ''}`,
    fix: { recommendation: 'See OWASP NHI Top 10 remediation for this class.' }
  };
}
const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;

export function scanIac(text, file, ctx = {}) {
  const out = []; let n = 0; const id = () => `${ctx.runId}-nhi-${file.replace(/\W/g,'_')}-${String(++n).padStart(3,'0')}`;
  // Over-broad IAM: Action "*" with Resource "*"
  const wildcard = /Action\s*=?\s*"?\*"?[\s\S]{0,80}?Resource\s*=?\s*"?\*"?/i;
  let m = wildcard.exec(text);
  if (m) out.push(mk(id(), 'CWE-272', 'high', 'Over-privileged NHI: IAM policy grants Action:* on Resource:* (NHI5)', file, lineOf(text, m.index), { identityType: 'iam-role', credentialType: 'none', scopes: ['*'] }, ctx));
  // Long-lived static access key
  m = /aws_iam_access_key|azuread_application_password|google_service_account_key/i.exec(text);
  if (m) out.push(mk(id(), 'CWE-321', 'high', 'Long-lived static credential created in IaC; prefer workload-identity federation (NHI7)', file, lineOf(text, m.index), { identityType: 'api-key', credentialType: 'static-key', federationAvailable: true }, ctx));
  return out;
}

export function scanCi(text, file, ctx = {}) {
  const out = []; let n = 0; const id = () => `${ctx.runId}-nhi-${file.replace(/\W/g,'_')}-${String(++n).padStart(3,'0')}`;
  let m = /permissions:\s*write-all/i.exec(text);
  if (m) out.push(mk(id(), 'CWE-272', 'medium', 'CI token over-privileged: permissions: write-all (NHI5)', file, lineOf(text, m.index), { identityType: 'github-app', credentialType: 'token', scopes: ['write-all'] }, ctx));
  // Hardcoded long-lived credential in CI env (AWS-key shape)
  m = /AKIA[0-9A-Z]{16}/.exec(text);
  if (m) out.push(mk(id(), 'CWE-798', 'high', 'Hardcoded long-lived credential in CI config (NHI2/NHI7)', file, lineOf(text, m.index), { identityType: 'api-key', credentialType: 'static-key' }, ctx));
  return out;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  import('node:fs').then(({ readFileSync }) => {
    const [file, kind, runId] = process.argv.slice(2); // kind: iac|ci
    const text = readFileSync(file, 'utf8');
    const fn = kind === 'ci' ? scanCi : scanIac;
    console.log(JSON.stringify(fn(text, file, { runId: runId ?? 'RUN' }), null, 2));
  });
}
