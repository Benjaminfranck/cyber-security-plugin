import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parse as parseOpengrep } from './adapters/opengrep.mjs';
import { parse as parseGitleaks } from './adapters/gitleaks.mjs';
import { parse as parseOsv } from './adapters/osv.mjs';
import { parse as parseTrivy } from './adapters/trivy.mjs';
import { parse as parseNuclei } from './adapters/nuclei.mjs';

const ctx = { runId: 'RUN-1' };

test('opengrep adapter: SARIF → injection findings', () => {
  const sarif = { runs: [{ tool: { driver: { name: 'opengrep', rules: [
    { id: 'r', properties: { 'security-severity': '8.0', tags: ['external/cwe/cwe-89'] } }
  ] } }, results: [{ ruleId: 'r', message: { text: 'x' }, level: 'error',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'a.ts' }, region: { startLine: 1, snippet: { text: 'q' } } } }] }] }] };
  const fs = parseOpengrep(JSON.stringify(sarif), ctx);
  assert.equal(fs[0].source, 'opengrep');
  assert.equal(fs[0].cwe, 'CWE-89');
  assert.ok(fs[0].location.file === 'a.ts');
});

test('gitleaks adapter: SARIF → secrets finding with masked secret', () => {
  const sarif = { runs: [{ tool: { driver: { name: 'gitleaks', rules: [
    { id: 'aws-key', properties: { tags: ['external/cwe/cwe-798'] } }
  ] } }, results: [{ ruleId: 'aws-key', message: { text: 'AWS key' }, level: 'error',
    properties: { secret: 'AKIAIOSFODNN7EXAMPLE' },
    locations: [{ physicalLocation: { artifactLocation: { uri: '.env' }, region: { startLine: 3 } } }] }] }] };
  const fs = parseGitleaks(JSON.stringify(sarif), ctx);
  assert.equal(fs[0].category, 'secrets');
  assert.equal(fs[0].cwe, 'CWE-798');
  assert.ok(/AKIA\*+/.test(fs[0].evidence.secretMasked));
  assert.ok(!JSON.stringify(fs[0]).includes('FODNN7EXAMPLE')); // raw secret never stored
});

test('osv adapter: SARIF → deps finding carrying CVE', () => {
  const sarif = { runs: [{ tool: { driver: { name: 'osv-scanner', rules: [
    { id: 'CVE-2024-1234', properties: { 'security-severity': '9.8' }, help: { text: 'Upgrade lodash.' } }
  ] } }, results: [{ ruleId: 'CVE-2024-1234', message: { text: 'Vulnerable lodash' }, level: 'error',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'package-lock.json' }, region: { startLine: 1 } } }] }] }] };
  const fs = parseOsv(JSON.stringify(sarif), { runId: 'RUN-1' });
  assert.equal(fs[0].category, 'deps');
  assert.equal(fs[0].cve, 'CVE-2024-1234');
  assert.equal(fs[0].cwe, 'CWE-1395');
  assert.equal(fs[0].severity, 'critical');
});

test('trivy adapter: IaC misconfig → config finding', () => {
  const sarif = { runs: [{ tool: { driver: { name: 'trivy', rules: [
    { id: 'AVD-AWS-0089', name: 'S3 bucket public', properties: { 'security-severity': '7.5', tags: ['external/cwe/cwe-16'] } }
  ] } }, results: [{ ruleId: 'AVD-AWS-0089', message: { text: 'Public S3 bucket' }, level: 'error',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'main.tf' }, region: { startLine: 5 } } }] }] }] };
  const fs = parseTrivy(JSON.stringify(sarif), { runId: 'RUN-1' });
  assert.equal(fs[0].category, 'config');
  assert.equal(fs[0].location.file, 'main.tf');
});

test('nuclei adapter: SARIF → dynamic finding with endpoint', () => {
  const sarif = { runs: [{ tool: { driver: { name: 'nuclei', rules: [
    { id: 'exposed-env', name: 'Exposed .env file', properties: { 'security-severity': '7.5', tags: ['external/cwe/cwe-200'] } }
  ] } }, results: [{ ruleId: 'exposed-env', message: { text: 'http://app/.env exposed' }, level: 'error',
    locations: [{ physicalLocation: { artifactLocation: { uri: 'http://app/.env' }, region: { startLine: 1 } } }] }] }] };
  const fs = parseNuclei(JSON.stringify(sarif), { runId: 'RUN-1' });
  assert.equal(fs[0].source, 'nuclei');
  assert.equal(fs[0].category, 'dynamic');
  assert.equal(fs[0].cwe, 'CWE-200');
  assert.ok(fs[0].endpoint.url.includes('/.env'));
});
