/**
 * Aggregation helpers for the trends tab.
 *
 * The API already returns an aggregated `TrendsResponse`, but the dashboard
 * also derives the same numbers from raw `ScanSummary` / `FindingDTO` lists —
 * and the demo fixtures use the same helpers, so the shapes always agree.
 */

import type { CweCount, LatencySummary, ScanSummary, ScansPerDayPoint, VerificationTrend } from './api';
import type { Finding } from '@proofgate/types';

/** Nearest-rank percentile over an unsorted list. `null` for an empty list. */
function sortedValues(values: readonly number[]): number[] {
  return [...values].filter((value) => Number.isFinite(value)).sort((a, b) => a - b);
}

/**
 * Linear-interpolated percentile (the "inclusive" definition used by NumPy and
 * Excel), on values that do not need to be sorted.
 *
 * `p` is `0..100`. Returns `null` when there is nothing to measure.
 */
export function percentile(values: readonly number[], p: number): number | null {
  const sorted = sortedValues(values);
  if (sorted.length === 0) return null;
  if (!Number.isFinite(p) || p < 0 || p > 100) return null;
  if (sorted.length === 1) return sorted[0];
  const rank = (p / 100) * (sorted.length - 1);
  const lower = Math.floor(rank);
  const upper = Math.ceil(rank);
  if (lower === upper) return sorted[lower];
  const weight = rank - lower;
  return sorted[lower] + (sorted[upper] - sorted[lower]) * weight;
}

export function p50(values: readonly number[]): number | null {
  return percentile(values, 50);
}

export function p95(values: readonly number[]): number | null {
  return percentile(values, 95);
}

/** p50 / p95 / count of `ScanSummary.durationMs`. */
export function summarizeLatency(scans: readonly ScanSummary[]): LatencySummary {
  const durations = scans.map((scan) => scan.durationMs);
  return {
    p50: p50(durations) ?? 0,
    p95: p95(durations) ?? 0,
    count: durations.length,
  };
}

/** UTC `YYYY-MM-DD` for a timestamp, or `null` when unparsable. */
function utcDay(iso: string): string | null {
  const epoch = Date.parse(iso);
  if (Number.isNaN(epoch)) return null;
  return new Date(epoch).toISOString().slice(0, 10);
}

const GATE_BUCKET: Readonly<Record<string, 'block' | 'warn' | 'pass'>> = {
  BLOCK: 'block',
  WARN: 'warn',
  PASS: 'pass',
  ERROR: 'warn',
};

/**
 * Scans per day, split by gate status. Days are UTC and sorted ascending.
 * `ERROR` scans are counted in the `warn` bucket so nothing disappears from
 * the total, and the returned `day` is always a `YYYY-MM-DD` string.
 */
export function aggregateScansPerDay(scans: readonly ScanSummary[]): ScansPerDayPoint[] {
  const byDay = new Map<string, ScansPerDayPoint>();
  for (const scan of scans) {
    const day = utcDay(scan.createdAt);
    if (!day) continue;
    const bucket = GATE_BUCKET[scan.gateStatus] ?? 'warn';
    const point = byDay.get(day) ?? { day, block: 0, warn: 0, pass: 0 };
    point[bucket] += 1;
    byDay.set(day, point);
  }
  return [...byDay.values()].sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));
}

/** Add zero-filled days so a bar chart has a continuous x axis. */
export function fillMissingDays(
  points: readonly ScansPerDayPoint[],
  options: { days: number; endDay?: string },
): ScansPerDayPoint[] {
  const endEpoch = options.endDay ? Date.parse(`${options.endDay}T00:00:00.000Z`) : Date.now();
  if (Number.isNaN(endEpoch)) return [...points];
  const existing = new Map(points.map((point) => [point.day, point]));
  const out: ScansPerDayPoint[] = [];
  const span = Math.max(0, Math.min(options.days, 366));
  for (let offset = span - 1; offset >= 0; offset -= 1) {
    const day = new Date(endEpoch - offset * 86_400_000).toISOString().slice(0, 10);
    out.push(existing.get(day) ?? { day, block: 0, warn: 0, pass: 0 });
  }
  return out;
}

export function maxDailyTotal(points: readonly ScansPerDayPoint[]): number {
  return points.reduce((max, point) => Math.max(max, point.block + point.warn + point.pass), 0);
}

/** CWE -> finding count, most frequent first, ties broken by CWE id. */
export function aggregateCweDistribution(findings: readonly Pick<Finding, 'cwe'>[]): CweCount[] {
  const counts = new Map<string, number>();
  for (const finding of findings) {
    counts.set(finding.cwe, (counts.get(finding.cwe) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([cwe, count]) => ({ cwe, count }))
    .sort((a, b) => (b.count !== a.count ? b.count - a.count : a.cwe < b.cwe ? -1 : 1));
}

/**
 * Verification pass rate.
 *
 * Only a fully `VERIFIED` run counts as a pass: `TYPE_AND_RESCAN_VERIFIED` is
 * deliberately the weaker label, so it is reported separately and never folded
 * into the rate. `null` when nothing was attempted.
 */
export function verificationPassRate(input: {
  verified: number;
  typeAndRescan: number;
  rejected: number;
  failedToReproduce: number;
}): number | null {
  const total =
    input.verified + input.typeAndRescan + input.rejected + input.failedToReproduce;
  if (total === 0) return null;
  return input.verified / total;
}

export function verificationTrend(input: {
  verified: number;
  typeAndRescan: number;
  rejected: number;
  failedToReproduce: number;
}): VerificationTrend {
  return { ...input, passRate: verificationPassRate(input) ?? 0 };
}

export function totalScans(points: readonly ScansPerDayPoint[]): {
  block: number;
  warn: number;
  pass: number;
  total: number;
} {
  const totals = points.reduce(
    (acc, point) => ({
      block: acc.block + point.block,
      warn: acc.warn + point.warn,
      pass: acc.pass + point.pass,
      total: acc.total + point.block + point.warn + point.pass,
    }),
    { block: 0, warn: 0, pass: 0, total: 0 },
  );
  return totals;
}
