/**
 * Build the dashboard as a static site with committed sample data, for the
 * Serverpod Cloud deployment when no API is configured.
 *
 * Serverpod Cloud serves files from the Dart server's `assets/` folder, so the
 * site has to be a plain static export there. Two things in the App Router
 * prevent `output: 'export'`, and neither is wanted in demo mode:
 *
 *   - the same-origin proxy route (`src/app/api/gate-proxy/...`), a dynamic
 *     route handler; the Dart server answers that path from snapshots instead;
 *   - `export const dynamic = 'force-dynamic'` on the pages that read the
 *     session cookie or the query string in live mode. In demo mode the data
 *     comes from committed fixtures, so the pages are static.
 *
 * Rather than change the live application, this script builds a copy of the
 * sources with those two differences and leaves the working tree alone. The
 * copy, the rewrites and the build live in `scripts/lib/static-export.mjs`.
 *
 * Usage (from `packages/web`):
 *
 *   node scripts/export-demo.mjs [apiUrl]
 *
 * `apiUrl` is the public base URL of the API the exported site links to (the
 * `/login` page builds its GitHub link from it). It defaults to
 * `PROOFGATE_API_URL`, then to `http://127.0.0.1:8080`.
 *
 * Output: `.demo-export/out/`. Nothing else is written.
 */

import { buildStaticExport } from './lib/static-export.mjs';

const apiUrl = process.argv[2] || process.env.PROOFGATE_API_URL || 'http://127.0.0.1:8080';

console.log(JSON.stringify(buildStaticExport({ mode: 'demo', apiUrl }), null, 2));
