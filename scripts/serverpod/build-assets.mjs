/**
 * Build the files the Serverpod server ships in `assets/`.
 *
 *   assets/web        the dashboard as a static export with sample data
 *   assets/web-live   the dashboard as a static export that reads the API in
 *                     the browser (served when PROOFGATE_API_URL is set)
 *   assets/demo-api   recorded answers of the demo API for the site's proxy
 *
 * All three come from the real application (`packages/web`), never
 * hand-written: `export-demo.mjs` / `export-live.mjs` build the site and
 * `snapshot-demo-api.mjs` records the proxy answers from a running demo-mode
 * server. This script runs them and copies the results into
 * `serverpod/proofgate_server/assets/`.
 *
 * Usage (from the repository root):
 *
 *   node scripts/serverpod/build-assets.mjs [--only demo|live] [--api-url <url>] [--demo-url <url>] [--port <n>]
 *
 *   --only      build one export instead of both. `demo` also records the
 *               proxy answers; `live` only rebuilds `assets/web-live`.
 *   --api-url   the API base URL the exported site links to (the `/login`
 *               page builds its GitHub link from it). Demo export only.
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

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const at = args.indexOf(`--${name}`);
  return at >= 0 && args[at + 1] ? args[at + 1] : fallback;
};
const only = option('only', '');
const apiUrl = option('api-url', 'https://proof-gate.serverpod.space');
const givenDemoUrl = option('demo-url', '');
const port = Number(option('port', '3199'));

if (only !== '' && only !== 'demo' && only !== 'live') {
  throw new Error(`--only must be "demo" or "live", not "${only}"`);
}
const buildDemo = only === '' || only === 'demo';
const buildLive = only === '' || only === 'live';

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

function copyIntoAssets(name, from) {
  const to = path.join(serverRoot, 'assets', name);
  fs.rmSync(to, { recursive: true, force: true });
  fs.cpSync(from, to, { recursive: true });
  return countFiles(to);
}

const summary = { assets: path.join(serverRoot, 'assets') };

if (buildDemo) {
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

  summary.demo = {
    site: copyIntoAssets('web', path.join(webRoot, '.demo-export', 'out')),
    api: copyIntoAssets('demo-api', path.join(webRoot, '.demo-export', 'demo-api')),
    apiUrl,
    recordedFrom: givenDemoUrl || `http://127.0.0.1:${port}`,
  };
  summary.demo.answers = JSON.parse(
    fs.readFileSync(path.join(serverRoot, 'assets', 'demo-api', 'manifest.json'), 'utf8'),
  ).entries.length;
}

if (buildLive) {
  run(path.join('scripts', 'export-live.mjs'), [], webRoot);
  summary.live = { site: copyIntoAssets('web-live', path.join(webRoot, '.live-export', 'out')) };
}

console.log(JSON.stringify(summary, null, 2));
