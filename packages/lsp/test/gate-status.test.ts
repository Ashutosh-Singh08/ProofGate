import { describe, expect, it } from 'vitest';
import type { ScanResult } from '@proofgate/types';
import { gateStatusPayload } from '../src/gate-status';

function result(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    rootDir: '/repo',
    mode: 'full',
    gateStatus: 'BLOCK',
    durationMs: 1234,
    filesTotal: 12,
    filesRead: 7,
    routesScanned: 3,
    filesConsidered: [],
    findings: [],
    contextTrace: [],
    warnings: [],
    cacheHits: 4,
    cacheMisses: 9,
    counts: { block: 2, warn: 1, pass: 5 },
    gateReason: '2 blocking finding(s)',
    ...overrides,
  };
}

describe('gateStatusPayload', () => {
  it('reports the numbers of the last completed scan', () => {
    expect(gateStatusPayload(result())).toEqual({
      gateStatus: 'BLOCK',
      counts: { block: 2, warn: 1, pass: 5 },
      durationMs: 1234,
      cacheHits: 4,
      cacheMisses: 9,
      scanned: true,
      gateReason: '2 blocking finding(s)',
    });
  });

  it('says so honestly when no scan has completed', () => {
    const payload = gateStatusPayload(null);

    expect(payload.scanned).toBe(false);
    expect(payload.gateStatus).toBeNull();
    expect(payload.counts).toEqual({ block: 0, warn: 0, pass: 0 });
    expect(payload.durationMs).toBe(0);
    expect(payload.cacheHits).toBe(0);
    expect(payload.cacheMisses).toBe(0);
  });
});
