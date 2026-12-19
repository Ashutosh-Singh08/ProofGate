import type { Finding, ScanResult } from '@proofgate/types';
import type { FindingRecord, ScanRecord } from './stores/types';

/** `ScanSummary` from `docs/API.md`. */
export interface ScanSummary {
  id: string;
  repoId: string;
  prNumber: number | null;
  commitSha: string;
  triggerType: ScanRecord['triggerType'];
  gateStatus: ScanRecord['gateStatus'];
  durationMs: number | null;
  filesRead: number | null;
  countBlock: number;
  countWarn: number;
  createdAt: string;
}

/** The frozen `Finding` plus the two server-side fields from `docs/API.md`. */
export interface FindingDTO extends Finding {
  verificationStatus?: FindingRecord['verificationStatus'];
  patchDiff?: string | null;
}

export function toScanSummary(scan: ScanRecord): ScanSummary {
  return {
    id: scan.id,
    repoId: scan.repoId,
    prNumber: scan.prNumber,
    commitSha: scan.commitSha,
    triggerType: scan.triggerType,
    gateStatus: scan.gateStatus,
    durationMs: scan.durationMs,
    filesRead: scan.filesRead,
    countBlock: scan.countBlock,
    countWarn: scan.countWarn,
    createdAt: scan.createdAt,
  };
}

export function toFindingDto(record: FindingRecord): FindingDTO {
  const { scanId: _scanId, repoId: _repoId, createdAt: _createdAt, ...finding } = record;
  return {
    ...finding,
    verificationStatus: record.verificationStatus,
    patchDiff: record.patchDiff,
  };
}

export function toFinding(record: FindingRecord): Finding {
  const { scanId: _scanId, repoId: _repoId, createdAt: _createdAt, verificationStatus: _status, patchDiff: _patch, ...finding } = record;
  return finding;
}

/**
 * Rebuild a `ScanResult` from the persisted scan + findings so the real
 * `@proofgate/core` reporters (SARIF, PR-comment Markdown) can render a scan
 * that was stored days ago. Nothing is invented: unknown fields stay zero.
 */
export function toScanResult(scan: ScanRecord, findings: Finding[]): ScanResult {
  const gating = findings.filter((finding) => finding.gateAction !== 'PASS');
  return {
    rootDir: '',
    mode: scan.mode ?? 'full',
    gateStatus: scan.gateStatus,
    durationMs: scan.durationMs ?? 0,
    filesTotal: scan.filesTotal ?? 0,
    filesRead: scan.filesRead ?? 0,
    routesScanned: scan.routesScanned ?? 0,
    filesConsidered: [],
    findings,
    contextTrace: [],
    warnings: scan.warnings,
    cacheHits: 0,
    cacheMisses: 0,
    counts: { block: scan.countBlock, warn: scan.countWarn, pass: scan.countPass },
    gateReason: scan.gateReason ?? (gating.length === 0 ? 'no findings' : 'scan recorded'),
  };
}
