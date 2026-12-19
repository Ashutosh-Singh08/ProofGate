import { describe, expect, it } from 'vitest';
import {
  attackKindLabel,
  compareForDisplay,
  compareSeverityDesc,
  decisionTypeLabel,
  driftStatusLabel,
  findingStatusLabel,
  formatCount,
  formatDateTime,
  formatDuration,
  formatPercent,
  formatRelativeTime,
  gateActionLabel,
  gateStatusLabel,
  phaseLabel,
  severityLabel,
  severityRank,
  shortSha,
  sortBySeverityDesc,
  sortForDisplay,
  toUtcDay,
  truncate,
  verificationJobStatusLabel,
  verificationStatusLabel,
  verificationStepLabel,
} from '../src/lib/format';

describe('severity ordering', () => {
  it('ranks CRITICAL highest', () => {
    expect(severityRank('CRITICAL')).toBe(4);
    expect(severityRank('INFO')).toBe(0);
  });

  it('sorts by severity, highest first', () => {
    const sorted = sortBySeverityDesc([
      { severity: 'LOW' },
      { severity: 'CRITICAL' },
      { severity: 'MEDIUM' },
      { severity: 'HIGH' },
    ] as const);
    expect(sorted.map((entry) => entry.severity)).toEqual(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
    expect(compareSeverityDesc('CRITICAL', 'HIGH')).toBeLessThan(0);
    expect(compareSeverityDesc('LOW', 'LOW')).toBe(0);
  });

  it('orders findings by gate action, then severity, then file and line', () => {
    const items = [
      { gateAction: 'WARN', severity: 'HIGH', filePath: 'b.js', startLine: 1 },
      { gateAction: 'BLOCK', severity: 'MEDIUM', filePath: 'z.js', startLine: 9 },
      { gateAction: 'BLOCK', severity: 'CRITICAL', filePath: 'a.js', startLine: 4 },
      { gateAction: 'BLOCK', severity: 'CRITICAL', filePath: 'a.js', startLine: 2 },
    ] as const;

    const sorted = sortForDisplay(items);
    expect(sorted).toEqual([
      items[3],
      items[2],
      items[1],
      items[0],
    ]);
    expect(compareForDisplay(items[0], items[1])).toBeGreaterThan(0);
  });
});

describe('formatDuration', () => {
  it('formats milliseconds, seconds, minutes and hours', () => {
    expect(formatDuration(0)).toBe('0 ms');
    expect(formatDuration(310)).toBe('310 ms');
    expect(formatDuration(999)).toBe('999 ms');
    expect(formatDuration(1320)).toBe('1.32 s');
    expect(formatDuration(12_300)).toBe('12.3 s');
    expect(formatDuration(125_000)).toBe('2 m 5 s');
    expect(formatDuration(180_000)).toBe('3 m');
    expect(formatDuration(3_840_000)).toBe('1 h 4 m');
  });

  it('degrades honestly for missing or invalid input', () => {
    expect(formatDuration(null)).toBe('—');
    expect(formatDuration(undefined)).toBe('—');
    expect(formatDuration(Number.NaN)).toBe('—');
    expect(formatDuration(-1)).toBe('—');
  });
});

describe('formatRelativeTime', () => {
  const now = Date.parse('2026-06-01T12:00:00.000Z');

  it('describes recent, past and future timestamps', () => {
    expect(formatRelativeTime('2026-06-01T11:59:30.000Z', now)).toBe('just now');
    expect(formatRelativeTime('2026-06-01T09:00:00.000Z', now)).toBe('3 hours ago');
    expect(formatRelativeTime('2026-06-03T12:00:00.000Z', now)).toBe('in 2 days');
  });

  it('returns "unknown" for unparsable input', () => {
    expect(formatRelativeTime('not a date', now)).toBe('unknown');
    expect(formatRelativeTime(null, now)).toBe('unknown');
    expect(formatRelativeTime(undefined, now)).toBe('unknown');
  });

  it('formats absolute UTC timestamps and UTC days', () => {
    expect(formatDateTime('2026-06-01T10:00:00.000Z')).toBe('1 Jun 2026, 10:00 UTC');
    expect(formatDateTime('nope')).toBe('—');
    expect(toUtcDay('2026-06-01T23:59:59.000Z')).toBe('2026-06-01');
    expect(toUtcDay('nope')).toBeNull();
  });
});

describe('labels', () => {
  it('labels every frozen enum the pages render', () => {
    expect(severityLabel('CRITICAL')).toBe('Critical');
    expect(gateActionLabel('BLOCK')).toBe('Blocks merge');
    expect(gateStatusLabel('ERROR')).toBe('Error');
    expect(findingStatusLabel('needs_human_review')).toBe('Needs human review');
    expect(verificationStatusLabel('TYPE_AND_RESCAN_VERIFIED')).toBe(
      'Typecheck + rescan only (tests could not run)',
    );
    expect(verificationStatusLabel('SKIPPED')).toBe('Skipped (no sandbox or no provider)');
    expect(verificationJobStatusLabel('queued')).toBe('Queued');
    expect(verificationJobStatusLabel('VERIFIED')).toBe('Verified (exploit + tests)');
    expect(driftStatusLabel('suspended_drift')).toBe('Suspended — code drifted');
    expect(decisionTypeLabel('accepted_risk')).toBe('Accepted risk');
    expect(phaseLabel('exploit')).toBe('Exploit test');
    expect(verificationStepLabel('exploit-before')).toBe('Exploit must FAIL before patch');
    expect(attackKindLabel('sink')).toBe('Sink');
  });
});

describe('small formatters', () => {
  it('shortens a commit sha and handles missing values', () => {
    expect(shortSha('9f2c1ab3c4d5e6f7')).toBe('9f2c1ab');
    expect(shortSha('abc')).toBe('abc');
    expect(shortSha(null)).toBe('—');
  });

  it('truncates long text', () => {
    expect(truncate('short', 10)).toBe('short');
    expect(truncate('abcdefghijkl', 5)).toBe('abcd…');
  });

  it('formats percentages and counts, degrading for invalid input', () => {
    expect(formatPercent(0.4545)).toBe('45%');
    expect(formatPercent(0.4545, 1)).toBe('45.5%');
    expect(formatPercent(null)).toBe('—');
    expect(formatCount(1234)).toBe('1,234');
    expect(formatCount(null)).toBe('—');
  });
});
