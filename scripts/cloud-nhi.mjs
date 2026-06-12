// Read-only cloud NHI normalizers. Zero dependencies. Never makes calls itself —
// the prober runs the read-only CLI; this parses the output into NHI findings.
import { pathToFileURL } from 'node:url';
import process from 'node:process';

const DAY = 86400000;
const daysBetween = (a, b) => Math.floor((a - b) / DAY);

export function parseAwsCredentialReport(csv, { runId, account, now = new Date() } = {}) {
  const lines = (csv ?? '').trim().split('\n');
  if (lines.length < 2) return [];
  const cols = lines[0].split(',');
  const idx = (name) => cols.indexOf(name);
  const out = []; let n = 0;
  for (const row of lines.slice(1)) {
    const cells = row.split(',');
    const user = cells[idx('user')];
    if (!user || cells[idx('access_key_1_active')] !== 'true') continue;
    const rotated = cells[idx('access_key_1_last_rotated')];
    const used = cells[idx('access_key_1_last_used_date')];
    const ageDays = rotated && rotated !== 'N/A' ? daysBetween(now, new Date(rotated)) : null;
    const idleDays = used && used !== 'N/A' ? daysBetween(now, new Date(used)) : null;
    const stale = ageDays != null && ageDays > 90;
    const idle = idleDays != null && idleDays > 180;
    if (!stale && !idle) continue;
    const reasons = [stale && `key unrotated ${ageDays}d`, idle && `unused ${idleDays}d`].filter(Boolean).join('; ');
    out.push({
      id: `${runId}-cloud-nhi-${String(++n).padStart(3, '0')}`,
      source: 'cloud-nhi', category: 'nhi', cwe: stale ? 'CWE-321' : 'CWE-1392',
      severity: stale && idle ? 'high' : 'medium', confidence: 0.95,
      title: `Stale NHI: ${user} (${reasons})`,
      description: `Access key for ${user}: ${reasons}.`,
      nhi: { identityType: 'api-key', credentialType: 'static-key', ageDays: ageDays ?? undefined, lastUsedDays: idleDays ?? undefined },
      evidence: { request: `aws iam get-credential-report (read-only) on ${account}`, response: row },
      scores: { exposure: 'internet' },
      fingerprint: `cloud-nhi:${account}:${user}`,
      fix: { recommendation: 'Rotate or deprovision the key; prefer short-lived/federated credentials. Use /sec:rotate to plan rotation.' }
    });
  }
  return out;
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  import('node:fs').then(({ readFileSync }) => {
    const [file, runId, account] = process.argv.slice(2);
    console.log(JSON.stringify(parseAwsCredentialReport(readFileSync(file, 'utf8'), { runId, account }), null, 2));
  });
}
