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
import { isDemoEnabled } from '../../../../lib/api';
import { handleDemoRequest } from '../../../../lib/demo-api';
import { apiPathFromSegments, forwardToApi } from '../../../../lib/api-forward';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

type RouteContext = { params: Promise<{ path: string[] }> };

async function forward(req: NextRequest, context: RouteContext): Promise<Response> {
  const { path } = await context.params;
  const apiPath = apiPathFromSegments(path);

  if (isDemoEnabled()) {
    return handleDemoRequest({
      method: req.method,
      path: apiPath,
      query: req.nextUrl.searchParams,
    });
  }

  return forwardToApi(req, apiPath);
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
