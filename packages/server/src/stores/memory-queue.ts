import type { Queues, ScanJobData, VerifyJobData } from '../queues/types';

/**
 * In-memory queues.
 *
 * They record what was enqueued (and what was cancelled) so tests can assert
 * on the enqueue side without Redis; the worker functions themselves are
 * tested by calling them directly.
 */
export interface MemoryQueues extends Queues {
  readonly scanJobs: ScanJobData[];
  readonly verifyJobs: VerifyJobData[];
  readonly removedScanJobs: string[];
  reset(): void;
}

export function createMemoryQueues(): MemoryQueues {
  const scanJobs: ScanJobData[] = [];
  const verifyJobs: VerifyJobData[] = [];
  const removedScanJobs: string[] = [];

  return {
    scanJobs,
    verifyJobs,
    removedScanJobs,
    scan: {
      async add(job) {
        scanJobs.push(structuredClone(job));
        return { jobId: job.scanId };
      },
      async remove(jobId) {
        const index = scanJobs.findIndex((job) => job.scanId === jobId);
        removedScanJobs.push(jobId);
        if (index === -1) return false;
        scanJobs.splice(index, 1);
        return true;
      },
      async close() {
        /* nothing to release */
      },
    },
    verify: {
      async add(job) {
        verifyJobs.push(structuredClone(job));
        return { jobId: job.jobId };
      },
      async close() {
        /* nothing to release */
      },
    },
    async close() {
      /* nothing to release */
    },
    reset() {
      scanJobs.length = 0;
      verifyJobs.length = 0;
      removedScanJobs.length = 0;
    },
  };
}
