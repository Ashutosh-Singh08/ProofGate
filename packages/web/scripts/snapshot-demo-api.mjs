/**
 * Snapshot the demo API answers for the Serverpod Cloud deployment.
 *
 * The static site keeps calling the same-origin proxy (`/api/gate-proxy/...`)
 * from the browser — selecting another scan, exporting SARIF. On Serverpod
 * Cloud there is no Next.js route handler to answer it, so the Dart server
 * replays recorded answers instead. They are recorded here from a running
 * demo-mode server (`PROOFGATE_DEMO=1`), so the payloads are exactly what
 * `src/lib/demo-api.ts` returns and never hand-written twice.
 *
 * Usage (from `packages/web`, with the demo server running):
 *
 *   node scripts/snapshot-demo-api.mjs [baseUrl] [outDir]
 *
 * Defaults: `http://127.0.0.1:3106` and `.demo-export/demo-api`.
 *
 * Output: one `<n>.bin` per answer plus `manifest.json`
 * (`{ version, entries: [{ method, path, query, status, headers, file }] }`).
 * The query is stored sorted; the Dart server sorts the incoming query the
 * same way, so parameter order does not matter.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const packageRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const baseUrl = (process.argv[2] || 'http://127.0.0.1:3106').replace(/\/+$/, '');
const outDir = path.resolve(packageRoot, process.argv[3] || '.demo-export/demo-api');
const PREFIX = '/api/gate-proxy';

const readJson = (name) => JSON.parse(fs.readFileSync(path.join(packageRoot, 'src', 'demo', name), 'utf8'));
const scans = readJson('scans.json');
const repos = readJson('repos.json');
const verifications = readJson('verifications.json');

const scanIds = [...new Set(scans.map((scan) => scan.id))];
const repoIds = [...new Set((repos.items ?? repos).map((repo) => repo.id))];
const jobIds = [...new Set(verifications.map((job) => job.jobId))];

/** Every read path the dashboard can ask for in demo mode. */
const targets = [
  { path: '/api/health' },
  { path: '/api/auth/me' },
  { path: '/api/repos' },
  { path: '/api/repos', query: { limit: '20' } },
  { path: '/api/scans' },
  { path: '/api/scans', query: { limit: '20' } },
  { path: '/api/trends' },
  { path: '/api/trends', query: { days: '30' } },
  ...repoIds.flatMap((repoId) => [
    { path: '/api/scans', query: { repoId, limit: '20' } },
    { path: '/api/trends', query: { repoId, days: '30' } },
    { path: `/api/repos/${repoId}/decisions` },
    { path: `/api/repos/${repoId}/decisions`, query: { status: 'suspended_drift' } },
  ]),
  ...scanIds.flatMap((scanId) => [
    { path: `/api/scans/${scanId}` },
    { path: `/api/scans/${scanId}/sarif` },
  ]),
  ...jobIds.map((jobId) => ({ path: `/api/verifications/${jobId}` })),
];

const sortedQuery = (query) =>
  Object.entries(query ?? {})
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
    .join('&');

const KEEP_HEADERS = ['content-type', 'content-disposition', 'cache-control', 'x-proofgate-demo'];

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

const entries = [];
const seen = new Set();
for (const target of targets) {
  const query = sortedQuery(target.query);
  const key = `GET ${target.path}?${query}`;
  if (seen.has(key)) continue;
  seen.add(key);

  const url = `${baseUrl}${PREFIX}${target.path}${query ? `?${query}` : ''}`;
  const response = await fetch(url, { headers: { accept: '*/*' } });
  const body = Buffer.from(await response.arrayBuffer());
  const file = `${String(entries.length + 1).padStart(4, '0')}.bin`;
  fs.writeFileSync(path.join(outDir, file), body);

  const headers = {};
  for (const name of KEEP_HEADERS) {
    const value = response.headers.get(name);
    if (value !== null) headers[name] = value;
  }
  entries.push({ method: 'GET', path: target.path, query, status: response.status, headers, file });
}

fs.writeFileSync(path.join(outDir, 'manifest.json'), `${JSON.stringify({ version: 1, prefix: PREFIX, entries }, null, 2)}\n`);

const bytes = entries.reduce((total, entry) => total + fs.statSync(path.join(outDir, entry.file)).size, 0);
console.log(
  JSON.stringify(
    {
      outDir,
      baseUrl,
      scanIds,
      repoIds,
      jobIds,
      entries: entries.length,
      statuses: [...new Set(entries.map((entry) => entry.status))],
      bytes,
    },
    null,
    2,
  ),
);
