import { describe, expect, it } from 'vitest';
import {
  ApiError,
  buildQuery,
  buildUrl,
  createApiClient,
  defaultCodeForStatus,
  isDemoEnabled,
  resolveApiUrl,
  toApiError,
  type FetchLike,
} from '../src/lib/api';

interface StubCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
}

function stubFetch(
  responses: Array<{ status?: number; body?: unknown; text?: string; headers?: Record<string, string> }>,
): { fetch: FetchLike; calls: StubCall[] } {
  const calls: StubCall[] = [];
  let index = 0;
  const fetch: FetchLike = async (url, init) => {
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries((init?.headers ?? {}) as Record<string, string>)) {
      headers[key.toLowerCase()] = value;
    }
    calls.push({
      url,
      method: init?.method ?? 'GET',
      headers,
      body: typeof init?.body === 'string' ? init.body : undefined,
    });
    const spec = responses[Math.min(index, responses.length - 1)];
    index += 1;
    const status = spec.status ?? 200;
    const body =
      status === 204 || status === 205 || status === 304
        ? null
        : spec.text !== undefined
          ? spec.text
          : JSON.stringify(spec.body ?? {});
    return new Response(body, {
      status,
      headers: { 'content-type': 'application/json', ...(spec.headers ?? {}) },
    });
  };
  return { fetch, calls };
}

describe('buildUrl / buildQuery', () => {
  it('joins the base and the documented path without double slashes', () => {
    expect(buildUrl('http://127.0.0.1:8080/', '/api/scans')).toBe('http://127.0.0.1:8080/api/scans');
    expect(buildUrl('http://127.0.0.1:8080', 'api/scans')).toBe('http://127.0.0.1:8080/api/scans');
    expect(buildUrl('/api/gate-proxy', '/api/scans')).toBe('/api/gate-proxy/api/scans');
  });

  it('serialises query parameters in insertion order and drops empty values', () => {
    expect(buildQuery({ repoId: 'r1', limit: 20, cursor: undefined })).toBe('?repoId=r1&limit=20');
    expect(buildQuery({ repoId: '', limit: 20, cursor: null })).toBe('?limit=20');
    expect(buildQuery({})).toBe('');
    expect(buildQuery(undefined)).toBe('');
    expect(buildQuery({ status: 'suspended_drift' })).toBe('?status=suspended_drift');
  });

  it('percent-encodes values', () => {
    expect(buildQuery({ cursor: 'a b&c=d' })).toBe('?cursor=a+b%26c%3Dd');
  });
});

describe('createApiClient request building', () => {
  it('builds the documented URLs and query parameters', async () => {
    const { fetch, calls } = stubFetch([{ body: { items: [], nextCursor: null } }]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });

    await api.listScans({ repoId: 'repo 1', limit: 20, cursor: 'abc' });
    expect(calls[0].url).toBe('http://api.test/api/scans?repoId=repo+1&limit=20&cursor=abc');
    expect(calls[0].method).toBe('GET');
    expect(calls[0].headers.accept).toBe('application/json');
  });

  it('encodes path segments', async () => {
    const { fetch, calls } = stubFetch([{ body: {} }, { body: {} }, { body: {} }]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });

    await api.getScan('scan/with slash');
    await api.listDecisions('repo#1', 'suspended_drift');
    await api.startVerification('CWE-89:abc');

    expect(calls[0].url).toBe('http://api.test/api/scans/scan%2Fwith%20slash');
    expect(calls[1].url).toBe('http://api.test/api/repos/repo%231/decisions?status=suspended_drift');
    expect(calls[2].url).toBe('http://api.test/api/findings/CWE-89%3Aabc/verify');
    expect(calls[2].method).toBe('POST');
  });

  it('sends a JSON body and the forwarded session cookie', async () => {
    const { fetch, calls } = stubFetch([{ status: 200, body: { id: 'd1', status: 'revoked' } }]);
    const api = createApiClient({
      baseUrl: 'http://api.test',
      fetch,
      cookie: 'pg_session=jwt-value',
    });

    await api.patchDecision('d1', 'revoked');

    expect(calls[0].url).toBe('http://api.test/api/decisions/d1');
    expect(calls[0].method).toBe('PATCH');
    expect(calls[0].headers.cookie).toBe('pg_session=jwt-value');
    expect(calls[0].headers['content-type']).toBe('application/json');
    expect(JSON.parse(calls[0].body ?? '{}')).toEqual({ status: 'revoked' });
  });

  it('passes a bearer token when one is configured', async () => {
    const { fetch, calls } = stubFetch([{ body: { id: 'u1' } }]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch, bearerToken: 'jwt' });
    await api.me();
    expect(calls[0].headers.authorization).toBe('Bearer jwt');
  });

  it('returns undefined for 204 and parses JSON otherwise', async () => {
    const { fetch } = stubFetch([{ status: 204, text: '' }, { body: { jobId: 'j1', status: 'queued' } }]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });

    await expect(api.request('POST', '/api/auth/logout')).resolves.toBeUndefined();
    await expect(api.startVerification('f1')).resolves.toEqual({ jobId: 'j1', status: 'queued' });
  });

  it('builds the SARIF and event stream URLs', () => {
    const api = createApiClient({ baseUrl: '/api/gate-proxy', fetch: stubFetch([{}]).fetch });
    expect(api.scanSarifUrl('scan 1')).toBe('/api/gate-proxy/api/scans/scan%201/sarif');
    expect(api.verificationEventsUrl('job1')).toBe('/api/gate-proxy/api/verifications/job1/events');
    expect(api.scanEventsUrl('job1')).toBe('/api/gate-proxy/api/scans/job1/events');
  });
});

describe('error mapping', () => {
  it('surfaces the documented { error: { code, message } } shape', async () => {
    const { fetch } = stubFetch([
      { status: 403, body: { error: { code: 'forbidden', message: 'reviewer role required' } } },
    ]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });

    await expect(api.startVerification('f1')).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      code: 'forbidden',
      message: 'reviewer role required',
    });
  });

  it('maps a 401 to unauthorized and exposes it for the sign-in state', async () => {
    const { fetch } = stubFetch([{ status: 401, text: '' }]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });

    const error = await api.me().catch((err: unknown) => err);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe('unauthorized');
    expect((error as ApiError).isUnauthorized).toBe(true);
    expect((error as ApiError).isUnreachable).toBe(false);
    expect((error as ApiError).toBody()).toEqual({
      error: { code: 'unauthorized', message: 'HTTP 401' },
    });
  });

  it('falls back to the status code when the body is not the documented shape', async () => {
    const { fetch } = stubFetch([{ status: 429, text: 'slow down' }]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });

    const error = await api.getTrends().catch((err: unknown) => err);
    expect((error as ApiError).code).toBe('rate_limited');
    expect((error as ApiError).message).toBe('slow down');
  });

  it('ignores an unknown error code and uses the status default', async () => {
    const { fetch } = stubFetch([
      { status: 404, body: { error: { code: 'teapot', message: 'nope' } } },
    ]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });
    const error = await api.getScan('x').catch((err: unknown) => err);
    expect((error as ApiError).code).toBe('not_found');
    expect((error as ApiError).message).toBe('nope');
  });

  it('reports a transport failure as an unreachable network error', async () => {
    const fetch: FetchLike = async () => {
      throw new TypeError('fetch failed');
    };
    const api = createApiClient({ baseUrl: 'http://127.0.0.1:8080', fetch });
    const error = await api.health().catch((err: unknown) => err);

    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).isUnreachable).toBe(true);
    expect((error as ApiError).status).toBe(0);
    expect((error as ApiError).message).toContain('http://127.0.0.1:8080');
  });

  it('rejects a non-JSON 200 body', async () => {
    const { fetch } = stubFetch([{ status: 200, text: '<html>nope</html>' }]);
    const api = createApiClient({ baseUrl: 'http://api.test', fetch });
    const error = await api.health().catch((err: unknown) => err);
    expect((error as ApiError).message).toBe('ProofGate API returned a non-JSON body');
  });

  it('maps statuses to documented codes', () => {
    expect(defaultCodeForStatus(400)).toBe('validation');
    expect(defaultCodeForStatus(401)).toBe('unauthorized');
    expect(defaultCodeForStatus(403)).toBe('forbidden');
    expect(defaultCodeForStatus(404)).toBe('not_found');
    expect(defaultCodeForStatus(429)).toBe('rate_limited');
    expect(defaultCodeForStatus(500)).toBe('internal');
  });

  it('toApiError prefers the documented body over the status', async () => {
    const response = new Response(JSON.stringify({ error: { code: 'validation', message: 'bad limit' } }), {
      status: 400,
    });
    const error = await toApiError(response, 'http://api.test/api/scans');
    expect(error.code).toBe('validation');
    expect(error.message).toBe('bad limit');
  });
});

describe('environment resolution', () => {
  it('defaults to http://127.0.0.1:8080 and trims trailing slashes', () => {
    expect(resolveApiUrl({})).toBe('http://127.0.0.1:8080');
    expect(resolveApiUrl({ PROOFGATE_API_URL: '  ' })).toBe('http://127.0.0.1:8080');
    expect(resolveApiUrl({ PROOFGATE_API_URL: 'http://api.internal:9000/' })).toBe(
      'http://api.internal:9000',
    );
  });

  it('only enables demo mode for the exact value 1', () => {
    expect(isDemoEnabled({})).toBe(false);
    expect(isDemoEnabled({ PROOFGATE_DEMO: '0' })).toBe(false);
    expect(isDemoEnabled({ PROOFGATE_DEMO: 'true' })).toBe(false);
    expect(isDemoEnabled({ PROOFGATE_DEMO: '1' })).toBe(true);
  });
});
