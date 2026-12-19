'use client';

/**
 * Browser API client.
 *
 * The browser never talks to the ProofGate server directly (the `pg_session`
 * cookie is HttpOnly and the server origin differs), so every call goes
 * through the same-origin proxy route `/api/gate-proxy/...`, which forwards
 * the cookie server-side.
 *
 * The proxy stamps every response with `x-proofgate-demo: 1|0`. A page that was
 * server-rendered in one mode refuses to render data from the other one, so
 * demo and real data can never be mixed silently.
 */

import { createApiClient, type ApiClient, type FetchLike } from './api';
import { DEMO_HEADER, PROXY_BASE_URL, type DataMode } from './proxy';

export { DEMO_HEADER, PROXY_BASE_URL };
export type { DataMode };

function modeMismatchResponse(expected: DataMode, received: DataMode): Response {
  const message = `refusing to render ${received === 'demo' ? 'sample' : 'live'} data on a ${expected} page — reload after the server mode changes`;
  return new Response(JSON.stringify({ error: { code: 'validation', message } }), {
    status: 409,
    headers: { 'content-type': 'application/json', [DEMO_HEADER]: received === 'demo' ? '1' : '0' },
  });
}

/** `fetch` wrapper that refuses a response from the other mode. */
export function modeGuardedFetch(expected: DataMode): FetchLike {
  return async (input, init) => {
    const response = await fetch(input, init);
    const header = response.headers.get(DEMO_HEADER);
    if (header === null) return response;
    const received: DataMode = header === '1' ? 'demo' : 'live';
    if (received !== expected) return modeMismatchResponse(expected, received);
    return response;
  };
}

export function createBrowserApi(expected: DataMode): ApiClient {
  return createApiClient({
    baseUrl: PROXY_BASE_URL,
    fetch: modeGuardedFetch(expected),
    timeoutMs: 30_000,
  });
}
