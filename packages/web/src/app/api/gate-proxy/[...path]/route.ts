/**
 * Same-origin proxy to the ProofGate server.
 *
 * The browser cannot talk to `PROOFGATE_API_URL` directly: the `pg_session`
 * cookie is HttpOnly and the API is on another origin. Everything the client
 * components call goes through this route, which forwards the request
 * (including the cookie) server-side and streams the response back — including
 * the `text/event-stream` bodies used by the verification runner.
 *
 * In demo mode (`PROOFGATE_DEMO=1`) the route answers from `src/demo/` and
 * never reaches the API. Every response carries `x-proofgate-demo: 1|0` so the
 * browser can refuse to mix the two modes.
 */

import { NextRequest } from 'next/server';
import { resolveApiUrl } from '../../../../lib/api';
import { handleDemoRequest, DEMO_HEADER_NAME } from '../../../../lib/demo-api';
import { isDemoEnabled } from '../../../../lib/api';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

type RouteContext = { params: Promise<{ path: string[] }> };

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function errorBody(status: number, code: string, message: string, demo: boolean): Response {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      [DEMO_HEADER_NAME]: demo ? '1' : '0',
    },
  });
}

async function forward(req: NextRequest, context: RouteContext): Promise<Response> {
  const { path } = await context.params;
  const segments = path.map(safeDecode);
  const apiPath = `/${segments.map((segment) => encodeURIComponent(segment)).join('/')}`;
  const demo = isDemoEnabled();

  if (demo) {
    return handleDemoRequest({
      method: req.method,
      path: apiPath,
      query: req.nextUrl.searchParams,
    });
  }

  const apiUrl = resolveApiUrl();
  const target = `${apiUrl}${apiPath}${req.nextUrl.search}`;

  const headers = new Headers();
  for (const name of ['cookie', 'accept', 'content-type', 'authorization']) {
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
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return errorBody(502, 'internal', `ProofGate API unreachable at ${apiUrl}: ${detail}`, false);
  }

  const responseHeaders = new Headers();
  const contentType = upstream.headers.get('content-type');
  if (contentType) responseHeaders.set('content-type', contentType);
  responseHeaders.set('cache-control', 'no-store');
  responseHeaders.set(DEMO_HEADER_NAME, '0');
  const disposition = upstream.headers.get('content-disposition');
  if (disposition) responseHeaders.set('content-disposition', disposition);
  if (contentType && contentType.includes('text/event-stream')) {
    responseHeaders.set('connection', 'keep-alive');
    responseHeaders.set('x-accel-buffering', 'no');
  }
  const setCookies =
    typeof upstream.headers.getSetCookie === 'function' ? upstream.headers.getSetCookie() : [];
  for (const cookie of setCookies) responseHeaders.append('set-cookie', cookie);

  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

export async function GET(req: NextRequest, context: RouteContext): Promise<Response> {
  return forward(req, context);
}

export async function POST(req: NextRequest, context: RouteContext): Promise<Response> {
  return forward(req, context);
}

export async function PATCH(req: NextRequest, context: RouteContext): Promise<Response> {
  return forward(req, context);
}
