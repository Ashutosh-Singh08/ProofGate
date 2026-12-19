/**
 * Demo data source.
 *
 * Reads the committed sample JSON in `src/demo/` and answers the same shapes
 * `docs/API.md` documents, behind the same `limit` / `cursor` / `nextCursor`
 * contract. It is only ever used when `PROOFGATE_DEMO=1` (or inside the demo
 * proxy route), it never touches the network, and every page that renders its
 * output also renders the “Sample data — not your repository” banner.
 *
 * The findings, attack paths, context traces and scan durations come from real
 * `@proofgate/core` runs (see `scripts/build-demo-fixtures.mjs`); the decision
 * records and the two verification jobs are hand-written samples.
 */

import type { DecisionRecord, DriftStatus, Finding } from '@proofgate/types';
import type {
  DecisionListResponse,
  FindingDTO,
  RepoListResponse,
  ScanDetailResponse,
  ScanSummary,
  TrendsResponse,
  VerificationJob,
} from './api';
import { paginateKeyset } from './keyset';
import { aggregateCweDistribution, aggregateScansPerDay, summarizeLatency, verificationTrend } from './trends';

import reposJson from '../demo/repos.json';
import scansJson from '../demo/scans.json';
import scanFindingsJson from '../demo/scan-findings.json';
import decisionsJson from '../demo/decisions.json';
import verificationsJson from '../demo/verifications.json';
import findingSampleJson from '../demo/finding-sample.json';
import benchmarksJson from '../data/benchmarks.json';
import type { BenchmarkCard } from './demo-schema';

const repoList = reposJson as unknown as RepoListResponse;
const scans = scansJson as unknown as ScanSummary[];
const scanFindings = scanFindingsJson as unknown as Record<
  string,
  { findings: FindingDTO[]; warnings: string[] }
>;
const decisions = (decisionsJson as unknown as DecisionListResponse).items;
const verifications = verificationsJson as unknown as VerificationJob[];

export const DEMO_BANNER_TEXT = 'Sample data — not your repository';

export function demoRepos(params: { limit?: number; cursor?: string } = {}): RepoListResponse {
  const page = paginateKeyset(
    repoList.items.map((repo) => ({ ...repo, createdAt: repo.lastScanAt ?? '1970-01-01T00:00:00.000Z' })),
    params,
  );
  return {
    items: page.items.map(({ createdAt: _createdAt, ...repo }) => repo),
    nextCursor: page.nextCursor,
  };
}

export function demoScans(params: { repoId?: string; limit?: number; cursor?: string } = {}): {
  items: ScanSummary[];
  nextCursor: string | null;
} {
  const filtered = params.repoId
    ? scans.filter((scan) => scan.repoId === params.repoId)
    : scans;
  return paginateKeyset(filtered, params);
}

export function demoScanDetail(scanId: string): ScanDetailResponse | null {
  const scan = scans.find((entry) => entry.id === scanId);
  const detail = scanFindings[scanId];
  if (!scan || !detail) return null;
  return { scan, findings: detail.findings, warnings: detail.warnings };
}

export function demoScanFindings(scanId: string): FindingDTO[] {
  return scanFindings[scanId]?.findings ?? [];
}

export function demoDecisions(repoId: string, status?: DriftStatus): DecisionListResponse {
  // The sample repository owns every sample decision; an unknown repo has none.
  const items = repoList.items.some((repo) => repo.id === repoId)
    ? decisions
    : ([] as DecisionRecord[]);
  return { items: status ? items.filter((decision) => decision.status === status) : items };
}

export function demoVerifications(): VerificationJob[] {
  return verifications;
}

export function demoVerification(jobId: string): VerificationJob | null {
  return verifications.find((job) => job.jobId === jobId) ?? null;
}

export function demoTrends(params: { repoId?: string; days?: number } = {}): TrendsResponse {
  const days = Math.max(1, Math.min(Math.trunc(params.days ?? 30), 365));
  const relevant = params.repoId ? scans.filter((scan) => scan.repoId === params.repoId) : scans;
  const newest = relevant.reduce(
    (max, scan) => Math.max(max, Date.parse(scan.createdAt)),
    Number.NEGATIVE_INFINITY,
  );
  const windowStart = Number.isFinite(newest) ? newest - (days - 1) * 86_400_000 : 0;
  const windowed = relevant.filter((scan) => Date.parse(scan.createdAt) >= windowStart);
  const scanIds = new Set(windowed.map((scan) => scan.id));

  const findings = [...scanIds].flatMap((scanId) => demoScanFindings(scanId));
  const jobs = verifications.filter((job) => scanIds.has(job.scanId));

  return {
    scansPerDay: aggregateScansPerDay(windowed),
    latency: summarizeLatency(windowed),
    cweDistribution: aggregateCweDistribution(findings),
    verification: verificationTrend({
      verified: jobs.filter((job) => job.status === 'VERIFIED').length,
      typeAndRescan: jobs.filter((job) => job.status === 'TYPE_AND_RESCAN_VERIFIED').length,
      rejected: jobs.filter((job) => job.status === 'REJECTED').length,
      failedToReproduce: jobs.filter((job) => job.status === 'FAILED_TO_REPRODUCE').length,
    }),
  };
}

/** The sample finding rendered by the public homepage explorer. */
export function demoFindingSample(): Finding {
  return findingSampleJson as unknown as Finding;
}

export interface BenchmarkData {
  source: string;
  note: string;
  cards: BenchmarkCard[];
}

export function benchmarkCards(): BenchmarkData {
  return benchmarksJson as unknown as BenchmarkData;
}

export const DEMO_REPO_ID = repoList.items[0]?.id ?? 'repo-demo-express';
