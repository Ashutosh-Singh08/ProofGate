/**
 * Build the files the Serverpod server ships in `assets/`.
 *
 *   assets/web        the dashboard as a static export in demo mode
 *   assets/demo-api   recorded answers of the demo API for the site's proxy
 *
 * Both come from the real application (`packages/web`), never hand-written:
 * `export-demo.mjs` builds the site and `snapshot-demo-api.mjs` records the
 * proxy answers from a running demo-mode server. This script runs the two and
 * copies the results into `serverpod/proofgate_server/assets/`.
 *
 * Usage (from the repository root):
 *
 *   node scripts/serverpod/build-assets.mjs [--api-url <url>] [--demo-url <url>] [--port <n>]
 *
 *   --api-url   the API base URL the exported site links to (the `/login`
 *               page builds its GitHub link from it).
 *               Default: https://proof-gate.serverpod.space
 *   --demo-url  an already running demo-mode server to record from
 *               (`PROOFGATE_DEMO=1 next start`). When omitted, one is started
 *               on --port and stopped afterwards.
 *   --port      default 3199
 *
 * The demo server needs the normal production build of `packages/web`
 * (`pnpm --filter @proofgate/web run build`).
 */

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.dirname(path.dirname(path.dirname(fileURLToPath(import.meta.url))));
const webRoot = path.join(repoRoot, 'packages', 'web');
const serverRoot = path.join(repoRoot, 'serverpod', 'proofgate_server');
const exportDir = path.join(webRoot, '.demo-export');

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const at = args.indexOf(`--${name}`);
  return at >= 0 && args[at + 1] ? args[at + 1] : fallback;
};
const apiUrl = option('api-url', 'https://proof-gate.serverpod.space');
const givenDemoUrl = option('demo-url', '');
const port = Number(option('port', '3199'));

function run(script, scriptArgs, cwd) {
  const result = spawnSync(process.execPath, [script, ...scriptArgs], { cwd, stdio: 'inherit' });
  if (result.status !== 0) throw new Error(`${script} failed with exit code ${result.status}`);
}

function countFiles(directory) {
  let files = 0;
  let bytes = 0;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      const nested = countFiles(full);
      files += nested.files;
      bytes += nested.bytes;
    } else {
      files += 1;
      bytes += fs.statSync(full).size;
    }
  }
  return { files, bytes };
}

async function waitFor(url, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      /* not up yet */
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`timed out waiting for ${url}`);
}

run(path.join('scripts', 'export-demo.mjs'), [apiUrl], webRoot);

let demoServer = null;
let demoUrl = givenDemoUrl;
try {
  if (!demoUrl) {
    if (!fs.existsSync(path.join(webRoot, '.next', 'BUILD_ID'))) {
      throw new Error('packages/web has no production build — run `pnpm --filter @proofgate/web run build` first');
    }
    demoUrl = `http://127.0.0.1:${port}`;
    demoServer = spawn(
      process.execPath,
      [path.join(webRoot, 'node_modules', 'next', 'dist', 'bin', 'next'), 'start', '-H', '127.0.0.1', '-p', String(port)],
      { cwd: webRoot, stdio: 'ignore', env: { ...process.env, PROOFGATE_DEMO: '1' } },
    );
    await waitFor(`${demoUrl}/`);
  }
  run(path.join('scripts', 'snapshot-demo-api.mjs'), [demoUrl, path.join('.demo-export', 'demo-api')], webRoot);
} finally {
  demoServer?.kill();
}

const assets = path.join(serverRoot, 'assets');
fs.mkdirSync(assets, { recursive: true });
for (const [name, from] of [
  ['web', path.join(exportDir, 'out')],
  ['demo-api', path.join(exportDir, 'demo-api')],
]) {
  const to = path.join(assets, name);
  fs.rmSync(to, { recursive: true, force: true });
  fs.cpSync(from, to, { recursive: true });
}

const web = countFiles(path.join(assets, 'web'));
const demo = countFiles(path.join(assets, 'demo-api'));
const manifest = JSON.parse(fs.readFileSync(path.join(assets, 'demo-api', 'manifest.json'), 'utf8'));
console.log(
  JSON.stringify(
    {
      assets,
      apiUrl,
      recordedFrom: demoUrl,
      site: web,
      demoApi: { ...demo, answers: manifest.entries.length },
    },
    null,
    2,
  ),
);
