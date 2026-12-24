/**
 * Browser-data mode.
 *
 * The Serverpod Cloud deployment serves a static export of this package, so
 * there is no server to read the session cookie or the query string at request
 * time. With `NEXT_PUBLIC_PROOFGATE_BROWSER_DATA=1` the pages render a client
 * component that loads the same data in the browser through the same-origin
 * proxy (`/api/gate-proxy/...`) instead of on the server.
 *
 * Only server components call this, at build time: the flag decides which of
 * the two page implementations the export contains. The live Next.js
 * application never sets it and keeps rendering on the server.
 */

export const BROWSER_DATA_ENV = 'NEXT_PUBLIC_PROOFGATE_BROWSER_DATA';

export function browserDataEnabled(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return env[BROWSER_DATA_ENV] === '1';
}
