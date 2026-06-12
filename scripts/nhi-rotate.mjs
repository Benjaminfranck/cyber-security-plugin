// Rotation blast-radius + staged plan. READ-ONLY — never rotates. Zero dependencies.
import { pathToFileURL } from 'node:url';
import process from 'node:process';

export function findConsumers(secretName, files) {
  const out = [];
  for (const [path, content] of Object.entries(files ?? {})) {
    if (path.endsWith('.md')) continue;             // docs are not runtime consumers
    if (content.includes(secretName)) out.push(path);
  }
  return out;
}

export function buildRotationPlan(secretName, files) {
  const consumers = findConsumers(secretName, files);
  const stages = consumers.length === 0 ? ['No consumers found — verify the secret name; nothing to rotate.'] : [
    `1. Issue a NEW credential for ${secretName} alongside the old one (dual-credential window).`,
    `2. Roll the new value to all ${consumers.length} consumer(s): ${consumers.join(', ')} — deploy/restart each.`,
    `3. Verify every consumer is using the new credential (logs/health checks).`,
    `4. Revoke/disable the OLD ${secretName} credential once no traffic uses it.`
  ];
  return { secret: secretName, blastRadius: consumers.length, consumers, stages, note: 'Plan only — this tool never performs the rotation.' };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  // usage: node nhi-rotate.mjs <secretName> <file1> <file2> ...  (reads each file)
  import('node:fs').then(({ readFileSync }) => {
    const [secret, ...paths] = process.argv.slice(2);
    const files = {};
    for (const p of paths) { try { files[p] = readFileSync(p, 'utf8'); } catch {} }
    console.log(JSON.stringify(buildRotationPlan(secret, files), null, 2));
  });
}
