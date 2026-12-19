import { describe, expect, it } from 'vitest';
import type { ScanSummary } from '../src/lib/api';
import {
  aggregateCweDistribution,
  aggregateScansPerDay,
  fillMissingDays,
  maxDailyTotal,
  p50,
  p95,
  percentile,
  summarizeLatency,
  totalScans,
  verificationPassRate,
  verificationTrend,
} from '../src/lib/trends';

function scan(overrides: Partial<ScanSummary>): ScanSummary {
  return {
    id: 'scan-1',
    repoId: 'repo-1',
    prNumber: 1,
    commitSha: 'aaaaaaa',
    triggerType: 'pull_request',
    gateStatus: 'PASS',
    durationMs: 100,
    filesRead: 5,
    countBlock: 0,
    countWarn: 0,
    createdAt: '2026-05-30T10:00:00.000Z',
    ...overrides,
  };
}

describe('percentile', () => {
  it('returns null when there is nothing to measure', () => {
    expect(percentile([], 50)).toBeNull();
    expect(percentile([Number.NaN, Number.POSITIVE_INFINITY], 50)).toBeNull();
  });

  it('returns the single value for a single measurement', () => {
    expect(percentile([42], 50)).toBe(42);
    expect(percentile([42], 95)).toBe(42);
  });

  it('interpolates linearly and does not need sorted input', () => {
    const values = [10, 20, 30, 40];
    expect(percentile(values, 0)).toBe(10);
    expect(percentile(values, 100)).toBe(40);
    expect(percentile(values, 50)).toBe(25);
    expect(percentile([40, 10, 30, 20], 50)).toBe(25);
    expect(percentile(values, 95)).toBeCloseTo(38.5, 5);
  });

  it('handles the common p50 / p95 shortcuts', () => {
    const durations = [100, 200, 300, 400, 500];
    expect(p50(durations)).toBe(300);
    expect(p95(durations)).toBe(480);
  });

  it('rejects an out-of-range percentile', () => {
    expect(percentile([1, 2, 3], -1)).toBeNull();
    expect(percentile([1, 2, 3], 101)).toBeNull();
    expect(percentile([1, 2, 3], Number.NaN)).toBeNull();
  });

  it('summarises scan latency', () => {
    const summary = summarizeLatency([scan({ durationMs: 10 }), scan({ durationMs: 30 })]);
    expect(summary).toEqual({ p50: 20, p95: 29, count: 2 });
    expect(summarizeLatency([])).toEqual({ p50: 0, p95: 0, count: 0 });
  });
});

describe('aggregateScansPerDay', () => {
  it('groups by UTC day and splits by gate status', () => {
    const points = aggregateScansPerDay([
      scan({ id: 'a', gateStatus: 'BLOCK', createdAt: '2026-05-30T23:59:00.000Z' }),
      scan({ id: 'b', gateStatus: 'WARN', createdAt: '2026-05-30T01:00:00.000Z' }),
      scan({ id: 'c', gateStatus: 'PASS', createdAt: '2026-05-30T12:00:00.000Z' }),
      scan({ id: 'd', gateStatus: 'PASS', createdAt: '2026-05-31T00:00:00.000Z' }),
    ]);

    expect(points).toEqual([
      { day: '2026-05-30', block: 1, warn: 1, pass: 1 },
      { day: '2026-05-31', block: 0, warn: 0, pass: 1 },
    ]);
  });

  it('counts ERROR scans in the warn bucket so nothing disappears', () => {
    const points = aggregateScansPerDay([scan({ gateStatus: 'ERROR' })]);
    expect(points[0]).toMatchObject({ warn: 1, block: 0, pass: 0 });
  });

  it('skips unparsable timestamps', () => {
    expect(aggregateScansPerDay([scan({ createdAt: 'not a date' })])).toEqual([]);
  });

  it('fills missing days with zeros for a continuous axis', () => {
    const filled = fillMissingDays([{ day: '2026-05-30', block: 1, warn: 0, pass: 0 }], {
      days: 3,
      endDay: '2026-05-31',
    });
    expect(filled.map((point) => point.day)).toEqual(['2026-05-29', '2026-05-30', '2026-05-31']);
    expect(filled[0]).toEqual({ day: '2026-05-29', block: 0, warn: 0, pass: 0 });
    expect(maxDailyTotal(filled)).toBe(1);
  });

  it('totals a series', () => {
    expect(
      totalScans([
        { day: '2026-05-30', block: 2, warn: 1, pass: 5 },
        { day: '2026-05-31', block: 1, warn: 0, pass: 1 },
      ]),
    ).toEqual({ block: 3, warn: 1, pass: 6, total: 10 });
  });
});

describe('aggregateCweDistribution', () => {
  it('counts per CWE, most frequent first, ties broken by id', () => {
    const distribution = aggregateCweDistribution([
      { cwe: 'CWE-89' },
      { cwe: 'CWE-22' },
      { cwe: 'CWE-89' },
      { cwe: 'CWE-798' },
    ]);
    expect(distribution).toEqual([
      { cwe: 'CWE-89', count: 2 },
      { cwe: 'CWE-22', count: 1 },
      { cwe: 'CWE-798', count: 1 },
    ]);
  });

  it('returns an empty list for no findings', () => {
    expect(aggregateCweDistribution([])).toEqual([]);
  });
});

describe('verification pass rate', () => {
  it('counts only fully VERIFIED runs', () => {
    // The example from docs/API.md.
    expect(
      verificationPassRate({ verified: 5, typeAndRescan: 2, rejected: 3, failedToReproduce: 1 }),
    ).toBeCloseTo(0.4545, 4);
  });

  it('is null when nothing was attempted', () => {
    expect(
      verificationPassRate({ verified: 0, typeAndRescan: 0, rejected: 0, failedToReproduce: 0 }),
    ).toBeNull();
  });

  it('builds a trend block with a 0 rate instead of null', () => {
    expect(
      verificationTrend({ verified: 0, typeAndRescan: 1, rejected: 0, failedToReproduce: 0 }),
    ).toEqual({ verified: 0, typeAndRescan: 1, rejected: 0, failedToReproduce: 0, passRate: 0 });
  });
});
