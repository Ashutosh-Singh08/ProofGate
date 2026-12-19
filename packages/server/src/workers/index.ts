import { Worker, type ConnectionOptions, type Job } from 'bullmq';
import type Redis from 'ioredis';
import type { Logger } from '../logger';
import type { BullQueues } from '../queues/bullmq';
import { SCAN_QUEUE_NAME, VERIFY_QUEUE_NAME, type ScanJobData, type VerifyJobData } from '../queues/types';
import { runPrScan, type PrScanDeps } from './pr-scan-worker';
import { runVerification, type SandboxWorkerDeps } from './sandbox-worker';

export * from './pr-scan-worker';
export * from './sandbox-worker';
export * from './outbox-relay';

interface WorkerOptions {
  connection: Redis | ConnectionOptions;
  concurrency?: number;
  queues?: BullQueues;
  logger: Logger;
  /** Overrides the queue name; must match the queue set (see `BullQueues.names`). */
  queueName?: string;
}

function attachDeadLetter(
  worker: Worker,
  queueName: string,
  options: WorkerOptions,
): void {
  worker.on('failed', (job: Job | undefined, error: Error) => {
    if (!job) return;
    const maxAttempts = job.opts.attempts ?? 1;
    if (job.attemptsMade < maxAttempts) return;
    options.logger.error({ queueName, jobId: job.id, attemptsMade: job.attemptsMade, err: error }, 'job exhausted its attempts');
    void options.queues
      ?.moveToDeadLetter(queueName, job, error.message)
      .catch((deadLetterError: unknown) =>
        options.logger.error({ queueName, jobId: job.id, err: deadLetterError }, 'could not move the job to the dead-letter queue'),
      );
  });
}

/** BullMQ worker around {@link runPrScan}. */
export function createPrScanWorker(deps: PrScanDeps & WorkerOptions): Worker<ScanJobData> {
  const queueName = deps.queueName ?? deps.queues?.names.scan ?? SCAN_QUEUE_NAME;
  const worker = new Worker<ScanJobData>(
    queueName,
    async (job) => runPrScan(deps, job.data),
    { connection: deps.connection, concurrency: deps.concurrency ?? 2 },
  );
  attachDeadLetter(worker, queueName, deps);
  return worker;
}

/** BullMQ worker around {@link runVerification}. */
export function createSandboxWorker(deps: SandboxWorkerDeps & WorkerOptions): Worker<VerifyJobData> {
  const queueName = deps.queueName ?? deps.queues?.names.verify ?? VERIFY_QUEUE_NAME;
  const worker = new Worker<VerifyJobData>(
    queueName,
    async (job) => {
      await runVerification(deps, job.data);
    },
    { connection: deps.connection, concurrency: deps.concurrency ?? 1 },
  );
  attachDeadLetter(worker, queueName, deps);
  return worker;
}
