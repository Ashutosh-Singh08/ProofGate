/**
 * The three dashboard loads, written once against an {@link ApiClient}.
 *
 * The server-rendered pages call them with a client that forwards the session
 * cookie; the static export (browser-data mode, `static-mode.ts`) calls the very
 * same functions in the browser with a client that goes through the same-origin
 * proxy. One implementation, so the two modes can never drift apart.
 */

import type { DecisionRecord } from '@proofgate/types';
import type { ApiClient, ScanDetailResponse, ScanSummary, TrendsResponse } from './api';

/* --------------------------------------------------------------- dashboard */

export interface DashboardData {
  repoId: string | null;
  scans: ScanSummary[];
  nextCursor: string | null;
  detail: ScanDetailResponse | null;
}

export interface DashboardParams {
  repoId?: string;
  scan?: string;
}

export async function loadDashboardData(api: ApiClient, params: DashboardParams = {}): Promise<DashboardData> {
  let repoId = params.repoId ?? null;
  if (!repoId) {
    const repos = await api.listRepos({ limit: 1 });
    repoId = repos.items[0]?.id ?? null;
  }
  if (!repoId) {
    return { repoId: null, scans: [], nextCursor: null, detail: null };
  }
  const page = await api.listScans({ repoId, limit: 20 });
  const scanId = params.scan ?? page.items[0]?.id;
  const detail = scanId ? await api.getScan(scanId) : null;
  return { repoId, scans: page.items, nextCursor: page.nextCursor, detail };
}

/* ------------------------------------------------------------------ memory */

export interface MemoryData {
  repoId: string | null;
  decisions: DecisionRecord[];
  driftQueue: DecisionRecord[];
}

export interface MemoryParams {
  repoId?: string;
}

export async function loadMemoryData(api: ApiClient, params: MemoryParams = {}): Promise<MemoryData> {
  let repoId = params.repoId ?? null;
  if (!repoId) {
    const repos = await api.listRepos({ limit: 1 });
    repoId = repos.items[0]?.id ?? null;
  }
  if (!repoId) return { repoId: null, decisions: [], driftQueue: [] };
  const [all, drift] = await Promise.all([
    api.listDecisions(repoId),
    api.listDecisions(repoId, 'suspended_drift'),
  ]);
  return { repoId, decisions: all.items, driftQueue: drift.items };
}

/* ------------------------------------------------------------------ trends */

export interface TrendsData {
  repoId: string | null;
  days: number;
  trends: TrendsResponse;
  scans: ScanSummary[];
}

export interface TrendsParams {
  repoId?: string;
  days: number;
}

export function emptyTrends(): TrendsResponse {
  return {
    scansPerDay: [],
    latency: { p50: 0, p95: 0, count: 0 },
    cweDistribution: [],
    verification: {
      verified: 0,
      typeAndRescan: 0,
      rejected: 0,
      failedToReproduce: 0,
      passRate: 0,
    },
  };
}

export async function loadTrendsData(api: ApiClient, params: TrendsParams): Promise<TrendsData> {
  let repoId = params.repoId ?? null;
  if (!repoId) {
    const repos = await api.listRepos({ limit: 1 });
    repoId = repos.items[0]?.id ?? null;
  }
  if (!repoId) {
    return { repoId: null, days: params.days, trends: emptyTrends(), scans: [] };
  }
  const [trends, scans] = await Promise.all([
    api.getTrends({ repoId, days: params.days }),
    api.listScans({ repoId, limit: 20 }),
  ]);
  return { repoId, days: params.days, trends, scans: scans.items };
}

/** `?days=` as the trends page reads it: 30 by default, at most 365. */
export function parseDays(raw: string | undefined): number {
  const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
  if (!Number.isFinite(parsed) || parsed < 1) return 30;
  return Math.min(parsed, 365);
}
