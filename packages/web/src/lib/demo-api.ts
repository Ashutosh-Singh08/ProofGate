/**
 * Demo implementation of the `docs/API.md` routes, backed by `src/demo/`.
 *
 * Used only by the same-origin proxy route when `PROOFGATE_DEMO=1`. It answers
 * the read paths the dashboard needs; every mutating route refuses with the
 * documented error shape, so demo mode can never pretend that a verification
 * ran or that a decision changed.
 */

import {
  demoDecisions,
  demoRepos,
  demoScanDetail,
  demoScanFindings,
  demoScans,
  demoTrends,
  demoVerification,
} from './demo';
import { buildSarifLog } from './sarif';
import type { DriftStatus } from '@proofgate/types';

export const DEMO_HEADER_NAME = 'x-proofgate-demo';
export const DEMO_HEADER_VALUE = '1';

export interface DemoRequest {
  method: string;
  /** Decoded path, e.g. `/api/scans/scan-demo-1`. */
  path: string;
  query: URLSearchParams;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      [DEMO_HEADER_NAME]: DEMO_HEADER_VALUE,
    },
  });
}

function errorResponse(status: number, code: string, message: string): Response {
  return json({ error: { code, message } }, status);
}

const READ_ONLY_MESSAGE =
  'Demo mode is read-only: sample data is shown, but no scan, verification or decision change is executed.';

function parseLimit(query: URLSearchParams): number | undefined {
  const raw = query.get('limit');
  if (!raw) return undefined;
  const value = Number.parseInt(raw, 10);
  return Number.isFinite(value) && value > 0 ? value : undefined;
}

function parseDays(query: URLSearchParams): number | undefined {
  const raw = query.get('days');
  if (!raw) return undefined;
  const value = Number.parseInt(raw, 10);
  return Number.isFinite(value) && value > 0 ? value : undefined;
}

export function handleDemoRequest(request: DemoRequest): Response {
  const segments = request.path.split('/').filter((segment) => segment.length > 0);
  const method = request.method.toUpperCase();
  const query = request.query;

  if (method === 'GET' && segments.join('/') === 'api/health') {
    return json({ ok: true, db: 'down', redis: 'down', version: 'demo (sample data)' });
  }

  if (method === 'GET' && segments.join('/') === 'api/auth/me') {
    return json({ id: 'demo-user', username: 'demo-user', avatarUrl: null });
  }

  if (method === 'GET' && segments.join('/') === 'api/repos') {
    return json(demoRepos({ limit: parseLimit(query), cursor: query.get('cursor') ?? undefined }));
  }

  if (method === 'GET' && segments.join('/') === 'api/scans') {
    return json(
      demoScans({
        repoId: query.get('repoId') ?? undefined,
        limit: parseLimit(query),
        cursor: query.get('cursor') ?? undefined,
      }),
    );
  }

  if (segments[0] === 'api' && segments[1] === 'scans' && segments.length >= 3) {
    const scanId = segments[2];
    if (method === 'GET' && segments.length === 3) {
      const detail = demoScanDetail(scanId);
      return detail ? json(detail) : errorResponse(404, 'not_found', `no sample scan ${scanId}`);
    }
    if (method === 'GET' && segments.length === 4 && segments[3] === 'sarif') {
      const findings = demoScanFindings(scanId);
      if (!demoScanDetail(scanId)) {
        return errorResponse(404, 'not_found', `no sample scan ${scanId}`);
      }
      return new Response(JSON.stringify(buildSarifLog(findings, 'ProofGate (demo sample)'), null, 2), {
        status: 200,
        headers: {
          'content-type': 'application/sarif+json; charset=utf-8',
          'content-disposition': `attachment; filename="${scanId}.sarif.json"`,
          'cache-control': 'no-store',
          [DEMO_HEADER_NAME]: DEMO_HEADER_VALUE,
        },
      });
    }
    if (segments.length === 4 && segments[3] === 'events') {
      return errorResponse(403, 'forbidden', READ_ONLY_MESSAGE);
    }
  }

  if (
    segments[0] === 'api' &&
    segments[1] === 'repos' &&
    segments.length === 4 &&
    segments[3] === 'decisions' &&
    method === 'GET'
  ) {
    const status = (query.get('status') ?? undefined) as DriftStatus | undefined;
    return json(demoDecisions(segments[2], status));
  }

  if (method === 'GET' && segments.join('/') === 'api/trends') {
    return json(
      demoTrends({ repoId: query.get('repoId') ?? undefined, days: parseDays(query) }),
    );
  }

  if (segments[0] === 'api' && segments[1] === 'verifications' && segments.length >= 3) {
    if (method === 'GET' && segments.length === 3) {
      const job = demoVerification(segments[2]);
      return job ? json(job) : errorResponse(404, 'not_found', `no sample verification ${segments[2]}`);
    }
    if (segments.length === 4 && segments[3] === 'events') {
      return errorResponse(403, 'forbidden', READ_ONLY_MESSAGE);
    }
  }

  if (
    segments[0] === 'api' &&
    segments[1] === 'findings' &&
    segments.length === 4 &&
    segments[3] === 'verify'
  ) {
    return errorResponse(403, 'forbidden', READ_ONLY_MESSAGE);
  }

  if (segments[0] === 'api' && segments[1] === 'decisions' && method !== 'GET') {
    return errorResponse(403, 'forbidden', READ_ONLY_MESSAGE);
  }

  if (method !== 'GET') {
    return errorResponse(403, 'forbidden', READ_ONLY_MESSAGE);
  }

  return errorResponse(
    404,
    'not_found',
    `no sample data for ${method} ${request.path} — demo mode only implements the read routes the dashboard uses`,
  );
}
