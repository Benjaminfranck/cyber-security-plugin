// Dispatch raw scanner output to the right adapter and (CLI) write raw/<tool>.json. Zero deps.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';
import { parse as opengrep } from './adapters/opengrep.mjs';
import { parse as gitleaks } from './adapters/gitleaks.mjs';
import { parse as trufflehog } from './adapters/trufflehog.mjs';
import { parse as osv } from './adapters/osv.mjs';
import { parse as trivy } from './adapters/trivy.mjs';
import { parse as nuclei } from './adapters/nuclei.mjs';
import { parse as testssl } from './adapters/testssl.mjs';

const ADAPTERS = { opengrep, gitleaks, trufflehog, osv, trivy, nuclei, testssl };

export function normalize(tool, raw, ctx) {
  const fn = ADAPTERS[tool];
  if (!fn) throw new Error(`unknown tool: ${tool}`);
  return fn(raw, ctx);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  // usage: node run-scanner.mjs <tool> <rawFile> <runDir> <runId>
  const [tool, rawFile, runDir, runId] = process.argv.slice(2);
  if (!tool || !rawFile || !runDir || !runId) { console.error('usage: node run-scanner.mjs <tool> <rawFile> <runDir> <runId>'); process.exit(1); }
  let raw = '';
  try { raw = readFileSync(rawFile, 'utf8'); } catch (e) { console.error(`cannot read ${rawFile}: ${e.message}`); process.exit(1); }
  let findings = [];
  try { findings = normalize(tool, raw, { runId }); }
  catch (e) { console.error(`adapter error (${tool}): ${e.message}`); process.exit(2); }
  mkdirSync(join(runDir, 'raw'), { recursive: true });
  writeFileSync(join(runDir, 'raw', `${tool}.json`), JSON.stringify(findings, null, 2));
  console.log(`${tool}: ${findings.length} findings → raw/${tool}.json`);
}
