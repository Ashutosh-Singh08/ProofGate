import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import Redis from 'ioredis';
import type { ConnectionOptions, Worker } from 'bullmq';
import { createLogger } from '../src/logger';
import { createBullQueues, type BullQueues } from '../src/queues/bullmq';
import { createPrScanWorker } from '../src/workers';
import type { ScanJobData } from '../src/queues/types';
import { createMemoryStore } from '../src/stores/memory';
import { createMemoryRedisServices } from '../src/stores/memory-redis';
import { createLocalPathRepoSource } from '../src/repo-source/local-path';
import { createFixtureRepo, type FixtureRepo } from './helpers';

const REDIS_URL = process.env.PROOFGATE_TEST_REDIS_URL ?? 'redis://127.0.0.1:6379';
const logger = createLogger({ level: 'silent' });

/** BullMQ rejects ':' inside a custom job id, so the prefix must not contain one. */
const QUEUE_PREFIX = `pgtest-${process.pid}-${Date.now()}-`;

function connectionFrom(url: string): ConnectionOptions {
  const parsed = new URL(url);
  return {
    host: parsed.hostname,
    port: Number(parsed.port || 6379),
    ...(parsed.password ? { password: decodeURIComponent(parsed.password) } : {}),
    ...(parsed.username ? { username: decodeURIComponent(parsed.username) } : {}),
    maxRetriesPerRequest: null,
  };
}

async function probe(): Promise<boolean> {
  const client = new Redis(REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1, connectTimeout: 2_000 });
  try {
    await client.connect();
    return (await client.ping()) === 'PONG';
  } catch {
    return false;
  } finally {
    client.disconnect();
  }
}

const available = await probe();
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[bullmq-integration] Redis is not reachable at ${REDIS_URL}; the suite is skipped`);
}

describe.skipIf(!available)('BullMQ queues and workers (real Redis)', () => {
  let queues: BullQueues;
  let fixture: FixtureRepo;
  let workers: Worker[] = [];

  beforeAll(() => {
    queues = createBullQueues({
      connection: connectionFrom(REDIS_URL),
      logger,
      attempts: 1,
      // Isolated queue names: this suite never touches the shared `pr-scan`
      // queue, and cleaning up afterwards cannot remove anybody else's jobs.
      namePrefix: QUEUE_PREFIX,
    });
    fixture = createFixtureRepo();
  });

  afterEach(async () => {
    // A leaked worker keeps consuming from the queue and would steal the next
    // test's job.
    for (const worker of workers) await worker.close().catch(() => undefined);
    workers = [];
  });

  afterAll(async () => {
    if (queues) {
      for (const queue of [queues.scanQueue, queues.verifyQueue, queues.scanDlq, queues.verifyDlq]) {
        await queue.obliterate({ force: true }).catch(() => undefined);
      }
      await queues.close();
    }
    fixture?.cleanup();
  }, 60_000);

  it('enqueues and removes a job by id', async () => {
    const job: ScanJobData = {
      scanId: `${QUEUE_PREFIX}remove`,
      repoId: 'repo',
      repoFullName: 'acme/api',
      installationId: 1,
      prNumber: 1,
      commitSha: 'sha',
      baseSha: 'base',
      headRef: 'head',
      baseRef: 'main',
      triggerType: 'pull_request',
    };

    const added = await queues.scan.add(job);
    expect(added.jobId).toBe(job.scanId);

    const state = await queues.scanQueue.getJobState(job.scanId);
    expect(['waiting', 'delayed', 'prioritized']).toContain(state);

    expect(await queues.scan.remove(job.scanId)).toBe(true);
    expect(await queues.scanQueue.getJob(job.scanId)).toBeUndefined();
    expect(await queues.scan.remove(job.scanId)).toBe(false);
  });

  it('processes a real scan job through a BullMQ worker', async () => {
    const store = createMemoryStore();
    const redis = createMemoryRedisServices();

    const repo = await store.repos.upsertFromGithub({ githubRepoId: 1, fullName: 'acme/api', installationId: 5 });
    const scan = await store.scans.create({
      repoId: repo.id,
      prNumber: 9,
      commitSha: fixture.headSha,
      baseSha: fixture.baseSha,
      headRef: 'feature',
      baseRef: 'main',
      triggerType: 'pull_request',
    });

    const worker = createPrScanWorker({
      store,
      events: redis.events,
      repoSource: createLocalPathRepoSource({ mapping: new Map([['acme/api', fixture.rootDir]]), logger }),
      logger,
      connection: connectionFrom(REDIS_URL),
      concurrency: 1,
      queues,
      queueName: queues.names.scan,
    });
    workers.push(worker);

    const completed = new Promise<void>((resolve, reject) => {
      worker.once('completed', () => resolve());
      worker.once('failed', (_job, error) => reject(error));
    });

    await queues.scan.add({
      scanId: scan.id,
      repoId: repo.id,
      repoFullName: 'acme/api',
      installationId: 5,
      prNumber: 9,
      commitSha: fixture.headSha,
      baseSha: fixture.baseSha,
      headRef: 'feature',
      baseRef: 'main',
      triggerType: 'pull_request',
    });

    await completed;
    await worker.waitUntilReady();

    const stored = await store.scans.get(scan.id);
    expect(stored?.status).toBe('completed');
    expect(stored?.gateStatus).toBe('BLOCK');

    const findings = await store.findings.listByScan(scan.id);
    expect(findings.length).toBeGreaterThan(0);

    const dlq = await queues.scanDlq.getJobs();
    expect(dlq.filter((job) => (job.data?.data as { scanId?: string } | undefined)?.scanId === scan.id)).toHaveLength(0);
  }, 120_000);

  it('moves a job that exhausted its attempts to the dead-letter queue', async () => {
    const store = createMemoryStore();
    const repo = await store.repos.upsertFromGithub({ githubRepoId: 2, fullName: 'acme/broken' });
    const scan = await store.scans.create({ repoId: repo.id, commitSha: 'sha', triggerType: 'manual' });

    const failing = createPrScanWorker({
      store,
      events: createMemoryRedisServices().events,
      // A source that always fails: the scan row is marked failed and the job
      // exhausts its attempt budget.
      repoSource: {
        kind: 'local-path',
        async materialize() {
          throw new Error('no local checkout configured');
        },
      },
      logger,
      connection: connectionFrom(REDIS_URL),
      concurrency: 1,
      queues,
      queueName: queues.names.scan,
    });
    workers.push(failing);
    await failing.waitUntilReady();

    const failed = new Promise<Error>((resolve) => {
      failing.once('failed', (_job, error) => resolve(error));
    });

    await queues.scan.add({
      scanId: scan.id,
      repoId: repo.id,
      repoFullName: 'acme/broken',
      installationId: 0,
      prNumber: null,
      commitSha: 'sha',
      baseSha: null,
      headRef: null,
      baseRef: null,
      triggerType: 'manual',
    });

    const error = await failed;
    expect(error.message).toContain('no local checkout');

    // `attempts: 1` means the job is dead after the first failure; the worker
    // handler moves it to the dead-letter queue.
    let entry: Awaited<ReturnType<typeof queues.scanDlq.getJobs>>[number] | undefined;
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline) {
      const dead = await queues.scanDlq.getJobs();
      entry = dead.find((job) => (job.data?.data as { scanId?: string } | undefined)?.scanId === scan.id);
      if (entry) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }

    expect(entry).toBeDefined();
    expect(entry?.data.reason).toContain('no local checkout');
    expect(entry?.data.queue).toBe(queues.names.scan);

    const stored = await store.scans.get(scan.id);
    expect(stored?.status).toBe('failed');
  }, 120_000);
});
