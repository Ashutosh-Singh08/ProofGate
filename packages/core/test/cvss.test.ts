import { describe, expect, it } from 'vitest';
import { baseScore, scoreCvss, severityFromScore, vectorString } from '../src/analysis/cvss';

describe('CVSS 3.1', () => {
  it('scores the canonical critical vector', () => {
    const result = scoreCvss({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' });
    expect(result.score).toBe(9.8);
    expect(result.severity).toBe('CRITICAL');
    expect(result.vector).toBe('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  });

  it('scores an information-disclosure-only vector', () => {
    expect(baseScore({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' })).toBe(7.5);
  });

  it('scores a scope-changed remote code execution', () => {
    expect(baseScore({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'C', C: 'H', I: 'H', A: 'H' })).toBe(10);
  });

  it('scores an authenticated vector lower than an unauthenticated one', () => {
    const unauthenticated = baseScore({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' });
    const authenticated = baseScore({ AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' });
    expect(authenticated).toBeLessThan(unauthenticated);
  });

  it('returns zero when there is no impact', () => {
    expect(baseScore({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'N', I: 'N', A: 'N' })).toBe(0);
  });

  it('maps scores to severities', () => {
    expect(severityFromScore(0)).toBe('INFO');
    expect(severityFromScore(3.9)).toBe('LOW');
    expect(severityFromScore(4)).toBe('MEDIUM');
    expect(severityFromScore(7)).toBe('HIGH');
    expect(severityFromScore(9)).toBe('CRITICAL');
  });

  it('is deterministic', () => {
    const metrics = { AV: 'N', AC: 'H', PR: 'L', UI: 'R', S: 'U', C: 'L', I: 'L', A: 'L' } as const;
    expect(vectorString(metrics)).toBe(vectorString(metrics));
    expect(baseScore(metrics)).toBe(baseScore(metrics));
  });
});
