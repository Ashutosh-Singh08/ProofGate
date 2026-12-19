import type { PRScanJob } from '@proofgate/types';
import type { ScanTrigger } from '../stores/types';

/**
 * Queue contracts.
 *
 * BullMQ is the production implementation; `src/stores/memory-queue.ts`
 * records jobs in-process so routes and workers can be tested without Redis.
 */

export interface ScanJobData {
  scanId: string;
  repoId: string;
  repoFullName: string;
  installationId: number;
  prNumber: number | null;
  commitSha: string;
  baseSha: string | null;
  headRef: string | null;
  baseRef: string | null;
  triggerType: ScanTrigger;
}

/** Structural view of the frozen `PRScanJob` for PR-triggered scans. */
export function toPRScanJob(job: ScanJobData): PRScanJob {
  return {
    repoId: job.repoId,
    repoFullName: job.repoFullName,
    installationId: job.installationId,
    prNumber: job.prNumber ?? 0,
    commitSha: job.commitSha,
    baseSha: job.baseSha ?? '',
    headRef: job.headRef ?? '',
    baseRef: job.baseRef ?? '',
    scanId: job.scanId,
  };
}

export interface VerifyJobData {
  jobId: string;
  scanId: string;
  findingId: string;
  repoId: string;
  repoFullName: string;
  installationId: number;
  commitSha: string;
}

export interface ScanQueue {
  add(job: ScanJobData): Promise<{ jobId: string }>;
  /** Remove a job that has not started yet; `false` when it already ran. */
  remove(jobId: string): Promise<boolean>;
  close(): Promise<void>;
}

export interface VerifyQueue {
  add(job: VerifyJobData): Promise<{ jobId: string }>;
  close(): Promise<void>;
}

export interface Queues {
  scan: ScanQueue;
  verify: VerifyQueue;
  close(): Promise<void>;
}

export const SCAN_QUEUE_NAME = 'pr-scan';
export const VERIFY_QUEUE_NAME = 'sandbox-verify';
export const SCAN_DLQ_NAME = 'pr-scan-dlq';
export const VERIFY_DLQ_NAME = 'sandbox-verify-dlq';
