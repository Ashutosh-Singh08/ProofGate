/**
 * The `proofgate/gateStatus` payload.
 *
 * Every number here comes from a completed `@proofgate/core` scan; before the
 * first scan the payload says so instead of pretending the workspace is clean.
 */

import type { ScanResult } from '@proofgate/types';
import type { GateStatusPayload } from './protocol';

export function gateStatusPayload(result: ScanResult | null): GateStatusPayload {
  if (!result) {
    return {
      gateStatus: null,
      counts: { block: 0, warn: 0, pass: 0 },
      durationMs: 0,
      cacheHits: 0,
      cacheMisses: 0,
      scanned: false,
      gateReason: 'no scan has completed yet',
    };
  }

  return {
    gateStatus: result.gateStatus,
    counts: result.counts,
    durationMs: result.durationMs,
    cacheHits: result.cacheHits,
    cacheMisses: result.cacheMisses,
    scanned: true,
    gateReason: result.gateReason,
  };
}
