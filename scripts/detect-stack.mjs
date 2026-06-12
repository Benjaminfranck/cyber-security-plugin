// Stack detection for the sec plugin. Zero dependencies.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';

function has(dir, f) { return existsSync(join(dir, f)); }

export function detectStack(dir) {
  const languages = new Set();
  const frameworks = [];
  const iac = [];
  const lockfiles = [];
  let packageManager = null;

  // Node / JS-TS
  if (has(dir, 'package.json')) {
    languages.add('javascript');
    let pkg = {};
    try { pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')); } catch {}
    const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    if (has(dir, 'tsconfig.json') || Object.keys(deps).includes('typescript')) languages.add('typescript');
    for (const [fw, key] of [['next','next'],['react','react'],['express','express'],['vue','vue'],['svelte','svelte'],['angular','@angular/core'],['fastify','fastify']]) {
      if (deps[key]) frameworks.push(fw);
    }
    if (has(dir, 'pnpm-lock.yaml')) { packageManager = 'pnpm'; lockfiles.push('pnpm-lock.yaml'); }
    else if (has(dir, 'yarn.lock')) { packageManager = 'yarn'; lockfiles.push('yarn.lock'); }
    else if (has(dir, 'bun.lock') || has(dir, 'bun.lockb')) { packageManager = 'bun'; lockfiles.push(has(dir,'bun.lock')?'bun.lock':'bun.lockb'); }
    else if (has(dir, 'package-lock.json')) { packageManager = 'npm'; lockfiles.push('package-lock.json'); }
    else packageManager = packageManager ?? 'npm';
  }

  // Python
  if (has(dir, 'pyproject.toml') || has(dir, 'requirements.txt') || has(dir, 'setup.py')) {
    languages.add('python');
    if (has(dir, 'poetry.lock')) { packageManager = packageManager ?? 'poetry'; lockfiles.push('poetry.lock'); }
    else if (has(dir, 'uv.lock')) { packageManager = packageManager ?? 'uv'; lockfiles.push('uv.lock'); }
    else if (has(dir, 'Pipfile.lock')) { packageManager = packageManager ?? 'pipenv'; lockfiles.push('Pipfile.lock'); }
    else if (has(dir, 'requirements.txt')) lockfiles.push('requirements.txt');
  }

  // Go / Java / Rust
  if (has(dir, 'go.mod')) { languages.add('go'); if (has(dir,'go.sum')) lockfiles.push('go.sum'); }
  if (has(dir, 'pom.xml')) { languages.add('java'); lockfiles.push('pom.xml'); }
  if (has(dir, 'build.gradle') || has(dir, 'build.gradle.kts')) languages.add('java');
  if (has(dir, 'Cargo.toml')) { languages.add('rust'); if (has(dir,'Cargo.lock')) lockfiles.push('Cargo.lock'); }

  // Containers / IaC
  const hasDocker = has(dir, 'Dockerfile') || has(dir, 'docker-compose.yml') || has(dir, 'docker-compose.yaml');
  let topFiles = [];
  try { topFiles = readdirSync(dir); } catch {}
  if (topFiles.some(f => f.endsWith('.tf')) || has(dir, 'terraform')) iac.push('terraform');
  if (has(dir, 'k8s') || topFiles.some(f => /\.ya?ml$/.test(f) && /(deployment|service|kustomization)/i.test(f))) iac.push('kubernetes');
  if (topFiles.some(f => /template\.ya?ml$/.test(f)) || has(dir, 'cloudformation')) iac.push('cloudformation');
  if (has(dir, '.github/workflows')) iac.push('github-actions');

  return {
    languages: [...languages],
    packageManager: packageManager ?? null,
    frameworks,
    iac,
    hasDocker,
    lockfiles
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const dir = process.argv[2] || process.cwd();
  console.log(JSON.stringify(detectStack(dir), null, 2));
}
