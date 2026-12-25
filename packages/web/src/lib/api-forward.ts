/**
 * Forwarding to the ProofGate API, shared by the two same-origin routes:
 *
 * - `/api/gate-proxy/**` — what the dashboard's client components call;
 * - `/api/**` — everything else the browser has to reach on this origin
 *   (sign-in, the OAuth callback, logout), so the `pg_session` cookie belongs
 *   to the host the visitor is on and the server-rendered pages can read it.
 *
 * The browser cannot talk to `PROOFGATE_API_URL` directly: the session cookie
 * is HttpOnly and the API lives on another origin. Both routes therefore
 * forward the request server-side (cookie included) and stream the answer
 * back — including `text/event-stream` bodies.
 */

import type { NextRequest } from 'next/server';
import { resolveApiUrl } from './api';
import { DEMO_HEADER_NAME } from './demo-api';

/** Request headers that must survive the hop. */
const REQUEST_HEADERS = ['cookie', 'accept', 'content-type', 'authorization', 'accept-language'];

/**
 * Response headers that must survive the hop. `location` matters most: the
 * OAuth login and callback answer `302` and those redirects belong to the
 * browser, so they are returned instead of being followed here.
 */
const RESPONSE_HEADERS = [
  'content-type',
  'content-disposition',
  'location',
  'www-authenticate',
  'retry-after',
];

/**
 * A `Domain=` attribute would scope the cookie to the API's host and the
 * browser would drop it on this origin. The API issues host-only cookies, so
 * this only ever removes an attribute that must not be there.
 */
function stripDomain(cookie: string): string {
  return cookie.replace(/;\s*domain=[^;]*/gi, '');
}

export function errorBody(status: number, code: string, message: string, demo: boolean): Response {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      [DEMO_HEADER_NAME]: demo ? '1' : '0',
    },
  });
}

/** Decode a path segment without throwing on a malformed one. */
export function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/** `/api/...` from the route's catch-all segments, re-encoded. */
export function apiPathFromSegments(path: string[]): string {
  return `/${path.map(safeDecode).map((segment) => encodeURIComponent(segment)).join('/')}`;
}

export async function forwardToApi(req: NextRequest, apiPath: string): Promise<Response> {
  const apiUrl = resolveApiUrl();
  const target = `${apiUrl}${apiPath}${req.nextUrl.search}`;

  const headers = new Headers();
  for (const name of REQUEST_HEADERS) {
    const value = req.headers.get(name);
    if (value) headers.set(name, value);
  }

  const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method: req.method,
      headers,
      body: hasBody ? await req.arrayBuffer() : undefined,
      signal: req.signal,
      cache: 'no-store',
      // A `302` from the API is the browser's to follow.
      redirect: 'manual',
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return errorBody(502, 'internal', `ProofGate API unreachable at ${apiUrl}: ${detail}`, false);
  }

  const responseHeaders = new Headers();
  for (const name of RESPONSE_HEADERS) {
    const value = upstream.headers.get(name);
    if (value) responseHeaders.set(name, value);
  }
  responseHeaders.set('cache-control', 'no-store');
  responseHeaders.set(DEMO_HEADER_NAME, '0');

  const contentType = upstream.headers.get('content-type');
  if (contentType && contentType.includes('text/event-stream')) {
    responseHeaders.set('connection', 'keep-alive');
    responseHeaders.set('x-accel-buffering', 'no');
  }

  const setCookies =
    typeof upstream.headers.getSetCookie === 'function' ? upstream.headers.getSetCookie() : [];
  for (const cookie of setCookies) responseHeaders.append('set-cookie', stripDomain(cookie));

  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}
