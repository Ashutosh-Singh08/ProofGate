/**
 * Build the dashboard as a static site that reads the real API, for the
 * Serverpod Cloud deployment when `PROOFGATE_API_URL` is configured.
 *
 * A static export has no server to read the session cookie or the query
 * string, so this export is built with `NEXT_PUBLIC_PROOFGATE_BROWSER_DATA=1`:
 * the pages render a client component that runs the same loader the
 * server-rendered page runs, in the browser, through the same-origin proxy
 * `/api/gate-proxy/...`. The Serverpod front door forwards that path (and
 * `/api/**`) to the real ProofGate API, so login, scans, decisions, SARIF and
 * the verification stream all work on the public host.
 *
 * The live Next.js application is not modified: this builds a copy of the
 * sources (`scripts/lib/static-export.mjs`).
 *
 * Usage (from `packages/web`):
 *
 *   node scripts/export-live.mjs
 *
 * Output: `.live-export/out/`. Nothing else is written.
 */

import { buildStaticExport } from './lib/static-export.mjs';

console.log(JSON.stringify(buildStaticExport({ mode: 'live' }), null, 2));
