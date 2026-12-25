/**
 * Every other `/api/**` path, forwarded to the ProofGate API.
 *
 * `/api/gate-proxy/**` is a more specific route and keeps its own handler; this
 * catch-all exists so that sign-in, the OAuth callback and logout happen on the
 * origin the visitor is on. The API issues host-only cookies, so with the
 * forward in place the state cookie and the session cookie belong to this host
 * and the server-rendered pages can read them.
 *
 * In demo mode there is no API to forward to and the route says so instead of
 * pretending (`503`, the same answer the Serverpod front door gives).
 */

import { NextRequest } from 'next/server';
import { isDemoEnabled } from '../../../lib/api';
import { apiPathFromSegments, errorBody, forwardToApi } from '../../../lib/api-forward';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

type RouteContext = { params: Promise<{ path: string[] }> };

async function handle(req: NextRequest, context: RouteContext): Promise<Response> {
  const { path } = await context.params;
  // The catch-all sits under `/api`, so its segments are relative to it.
  const apiPath = `/api${apiPathFromSegments(path)}`;

  if (isDemoEnabled()) {
    return errorBody(
      503,
      'unavailable',
      'This deployment shows sample data: no ProofGate API is connected (PROOFGATE_DEMO=1).',
      true,
    );
  }

  return forwardToApi(req, apiPath);
}

export async function GET(req: NextRequest, context: RouteContext): Promise<Response> {
  return handle(req, context);
}

export async function POST(req: NextRequest, context: RouteContext): Promise<Response> {
  return handle(req, context);
}

export async function PATCH(req: NextRequest, context: RouteContext): Promise<Response> {
  return handle(req, context);
}

export async function PUT(req: NextRequest, context: RouteContext): Promise<Response> {
  return handle(req, context);
}

export async function DELETE(req: NextRequest, context: RouteContext): Promise<Response> {
  return handle(req, context);
}

export async function HEAD(req: NextRequest, context: RouteContext): Promise<Response> {
  return handle(req, context);
}
