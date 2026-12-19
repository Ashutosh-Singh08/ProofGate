import { Queue, type ConnectionOptions, type Job } from 'bullmq';
import type Redis from 'ioredis';
import type { Logger } from '../logger';
import {
  SCAN_DLQ_NAME,
  SCAN_QUEUE_NAME,
  VERIFY_DLQ_NAME,
  VERIFY_QUEUE_NAME,
  type Queues,
  type ScanJobData,
  type VerifyJobData,
} from './types';

export interface BullQueuesOptions {
  connection: Redis | ConnectionOptions;
  logger?: Logger;
  attempts?: number;
  backoffMs?: number;
  /**
   * Prefix for the queue names. Lets a test (or a second deployment) work on
   * its own `pr-scan` queue instead of sharing the default one.
   */
  namePrefix?: string;
}

interface DeadLetterPayload {
  queue: string;
  jobId: string | undefined;
  reason: string;
  attemptsMade: number;
  failedAt: string;
  data: unknown;
}

export interface BullQueues extends Queues {
  readonly names: { scan: string; verify: string; scanDlq: string; verifyDlq: string };
  readonly scanQueue: Queue<ScanJobData>;
  readonly verifyQueue: Queue<VerifyJobData>;
  readonly scanDlq: Queue<DeadLetterPayload>;
  readonly verifyDlq: Queue<DeadLetterPayload>;
  /** Republish a job that exhausted its attempts on the dead-letter queue. */
  moveToDeadLetter(queueName: string, job: Job, reason: string): Promise<void>;
}

/** BullMQ forbids ':' inside a custom job id; everything else is passed through. */
function sanitizeJobId(value: string): string {
  return value.replace(/[^a-zA-Z0-9_.-]/gu, '-');
}

export function createBullQueues(options: BullQueuesOptions): BullQueues {
  const attempts = options.attempts ?? 3;
  const prefix = options.namePrefix ?? '';
  const names = {
    scan: `${prefix}${SCAN_QUEUE_NAME}`,
    verify: `${prefix}${VERIFY_QUEUE_NAME}`,
    scanDlq: `${prefix}${SCAN_DLQ_NAME}`,
    verifyDlq: `${prefix}${VERIFY_DLQ_NAME}`,
  };
  const defaultJobOptions = {
    attempts,
    backoff: { type: 'exponential' as const, delay: options.backoffMs ?? 1_000 },
    removeOnComplete: { count: 1_000 },
    removeOnFail: { count: 1_000 },
  };

  const scanQueue = new Queue<ScanJobData>(names.scan, { connection: options.connection, defaultJobOptions });
  const verifyQueue = new Queue<VerifyJobData>(names.verify, { connection: options.connection, defaultJobOptions });
  const scanDlq = new Queue<DeadLetterPayload>(names.scanDlq, { connection: options.connection });
  const verifyDlq = new Queue<DeadLetterPayload>(names.verifyDlq, { connection: options.connection });

  const deadLetters = new Map<string, Queue<DeadLetterPayload>>([
    [names.scan, scanDlq],
    [names.verify, verifyDlq],
  ]);

  return {
    names,
    scanQueue,
    verifyQueue,
    scanDlq,
    verifyDlq,
    scan: {
      async add(job: ScanJobData) {
        // The job id is the scan id, so a dedup-driven cancel is a direct
        // `remove(scanId)` and a re-enqueue cannot create a duplicate.
        const added = await scanQueue.add('scan', job, { jobId: job.scanId });
        return { jobId: String(added.id ?? job.scanId) };
      },
      async remove(jobId: string) {
        // BullMQ's `remove` script answers 1 for any job that is not locked,
        // including a job that does not exist, so the job is looked up first to
        // keep `true` meaning "a waiting job was actually removed".
        const existing = await scanQueue.getJob(jobId);
        if (!existing) return false;
        const removed = await scanQueue.remove(jobId);
        return removed > 0;
      },
      async close() {
        await scanQueue.close();
      },
    },
    verify: {
      async add(job: VerifyJobData) {
        const added = await verifyQueue.add('verify', job, { jobId: job.jobId });
        return { jobId: String(added.id ?? job.jobId) };
      },
      async close() {
        await verifyQueue.close();
      },
    },
    async moveToDeadLetter(queueName: string, job: Job, reason: string): Promise<void> {
      const dlq = deadLetters.get(queueName);
      if (!dlq) {
        options.logger?.error({ queueName }, 'no dead-letter queue registered');
        return;
      }
      // BullMQ rejects custom job ids that contain ':', so the dead-letter id
      // is built from sanitized parts only.
      const deadId = `dead-${sanitizeJobId(queueName)}-${sanitizeJobId(job.id ?? 'unknown')}-${job.attemptsMade}`;
      await dlq.add(
        'dead',
        {
          queue: queueName,
          jobId: job.id,
          reason,
          attemptsMade: job.attemptsMade,
          failedAt: new Date().toISOString(),
          data: job.data,
        },
        { jobId: deadId },
      );
      options.logger?.error({ queueName, jobId: job.id, reason }, 'job moved to the dead-letter queue');
    },
    async close() {
      await Promise.allSettled([scanQueue.close(), verifyQueue.close(), scanDlq.close(), verifyDlq.close()]);
    },
  };
}
