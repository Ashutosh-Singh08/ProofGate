import { describe, expect, it } from 'vitest';
import { createApiClient, type FetchLike } from '../src/lib/api';
import {
  emptyTrends,
  loadDashboardData,
  loadMemoryData,
  loadTrendsData,
  parseDays,
} from '../src/lib/loaders';
import { browserDataEnabled } from '../src/lib/static-mode';

/**
 * A `fetch` that answers by path (query string included), the way the browser
 * client is wired: base URL `/api/gate-proxy`, every call same-origin.
 */
function routeFetch(routes: Record<string, { status?: number; body?: unknown }>) {
  const calls: string[] = [];
  const fetch: FetchLike = async (url) => {
    calls.push(url);
    const path = url.replace('/api/gate-proxy', '');
    const spec = routes[path] ?? {
      status: 404,
      body: { error: { code: 'not_found', message: `no stub for ${path}` } },
    };
    const status = spec.status ?? 200;
    return new Response(JSON.stringify(spec.body ?? {}), {
      status,
      headers: { 'content-type': 'application/json' },
    });
  };
  return { fetch, calls, api: () => createApiClient({ baseUrl: '/api/gate-proxy', fetch }) };
}

const scan = (id: string) => ({
  id,
  repoId: 'repo-1',
  prNumber: 7,
  commitSha: 'abc123',
  triggerType: 'pull_request' as const,
  gateStatus: 'BLOCK' as const,
  durationMs: 120,
  filesRead: 4,
  countBlock: 1,
  countWarn: 0,
  createdAt: '2026-05-31T10:00:00.000Z',
});

describe('loadDashboardData', () => {
  it('takes the first repository, its scans and the newest scan detail', async () => {
    const stub = routeFetch({
      '/api/repos?limit=1': { body: { items: [{ id: 'repo-1' }], nextCursor: null } },
      '/api/scans?repoId=repo-1&limit=20': {
        body: { items: [scan('scan-1'), scan('scan-2')], nextCursor: 'cursor-1' },
      },
      '/api/scans/scan-1': { body: { scan: scan('scan-1'), findings: [], warnings: [] } },
    });

    const data = await loadDashboardData(stub.api());

    expect(data.repoId).toBe('repo-1');
    expect(data.scans.map((entry) => entry.id)).toEqual(['scan-1', 'scan-2']);
    expect(data.nextCursor).toBe('cursor-1');
    expect(data.detail?.scan.id).toBe('scan-1');
    expect(stub.calls).toEqual([
      '/api/gate-proxy/api/repos?limit=1',
      '/api/gate-proxy/api/scans?repoId=repo-1&limit=20',
      '/api/gate-proxy/api/scans/scan-1',
    ]);
  });

  it('honours ?repoId and ?scan without asking for the repository list', async () => {
    const stub = routeFetch({
      '/api/scans?repoId=repo-9&limit=20': { body: { items: [scan('scan-1')], nextCursor: null } },
      '/api/scans/scan-2': { body: { scan: scan('scan-2'), findings: [], warnings: [] } },
    });

    const data = await loadDashboardData(stub.api(), { repoId: 'repo-9', scan: 'scan-2' });

    expect(data.repoId).toBe('repo-9');
    expect(data.detail?.scan.id).toBe('scan-2');
    expect(stub.calls).toEqual([
      '/api/gate-proxy/api/scans?repoId=repo-9&limit=20',
      '/api/gate-proxy/api/scans/scan-2',
    ]);
  });

  it('returns an empty page when the API has no repository for the caller', async () => {
    const stub = routeFetch({ '/api/repos?limit=1': { body: { items: [], nextCursor: null } } });

    const data = await loadDashboardData(stub.api());

    expect(data).toEqual({ repoId: null, scans: [], nextCursor: null, detail: null });
    expect(stub.calls).toEqual(['/api/gate-proxy/api/repos?limit=1']);
  });

  it('surfaces an API failure instead of an empty page', async () => {
    const stub = routeFetch({
      '/api/repos?limit=1': { status: 401, body: { error: { code: 'unauthorized', message: 'no session' } } },
    });

    await expect(loadDashboardData(stub.api())).rejects.toMatchObject({ status: 401, code: 'unauthorized' });
  });
});

describe('loadMemoryData', () => {
  it('loads every decision and the server-filtered drift queue', async () => {
    const stub = routeFetch({
      '/api/repos?limit=1': { body: { items: [{ id: 'repo-1' }], nextCursor: null } },
      '/api/repos/repo-1/decisions': { body: { items: [{ id: 'd-1', status: 'active' }] } },
      '/api/repos/repo-1/decisions?status=suspended_drift': {
        body: { items: [{ id: 'd-2', status: 'suspended_drift' }] },
      },
    });

    const data = await loadMemoryData(stub.api());

    expect(data.repoId).toBe('repo-1');
    expect(data.decisions.map((entry) => entry.id)).toEqual(['d-1']);
    expect(data.driftQueue.map((entry) => entry.id)).toEqual(['d-2']);
  });

  it('returns nothing when there is no repository', async () => {
    const stub = routeFetch({ '/api/repos?limit=1': { body: { items: [], nextCursor: null } } });

    expect(await loadMemoryData(stub.api())).toEqual({ repoId: null, decisions: [], driftQueue: [] });
  });
});

describe('loadTrendsData', () => {
  it('loads the window and the scans behind the SARIF export', async () => {
    const stub = routeFetch({
      '/api/repos?limit=1': { body: { items: [{ id: 'repo-1' }], nextCursor: null } },
      '/api/trends?repoId=repo-1&days=7': { body: { ...emptyTrends(), latency: { p50: 10, p95: 20, count: 1 } } },
      '/api/scans?repoId=repo-1&limit=20': { body: { items: [scan('scan-1')], nextCursor: null } },
    });

    const data = await loadTrendsData(stub.api(), { days: 7 });

    expect(data.repoId).toBe('repo-1');
    expect(data.days).toBe(7);
    expect(data.trends.latency).toEqual({ p50: 10, p95: 20, count: 1 });
    expect(data.scans).toHaveLength(1);
  });

  it('returns the empty window when there is no repository', async () => {
    const stub = routeFetch({ '/api/repos?limit=1': { body: { items: [], nextCursor: null } } });

    const data = await loadTrendsData(stub.api(), { days: 30 });

    expect(data).toEqual({ repoId: null, days: 30, trends: emptyTrends(), scans: [] });
  });
});

describe('parseDays', () => {
  it('defaults to 30 days and refuses nonsense', () => {
    expect(parseDays(undefined)).toBe(30);
    expect(parseDays('')).toBe(30);
    expect(parseDays('0')).toBe(30);
    expect(parseDays('-5')).toBe(30);
    expect(parseDays('abc')).toBe(30);
  });

  it('keeps a sane window and caps it at a year', () => {
    expect(parseDays('7')).toBe(7);
    expect(parseDays('365')).toBe(365);
    expect(parseDays('5000')).toBe(365);
  });
});

describe('browserDataEnabled', () => {
  it('is off unless the export asks for it', () => {
    expect(browserDataEnabled({})).toBe(false);
    expect(browserDataEnabled({ NEXT_PUBLIC_PROOFGATE_BROWSER_DATA: '0' })).toBe(false);
    expect(browserDataEnabled({ NEXT_PUBLIC_PROOFGATE_BROWSER_DATA: '1' })).toBe(true);
  });
});
