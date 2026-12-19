#!/usr/bin/env node
import { loadConfig } from './config';
import { createDatabase } from './db/pool';
import { runMigrations } from './db/migrate';
import { GitHubClient } from './github/client';
import { createLogger } from './logger';
import { createMetrics } from './metrics';
import { createBullQueues } from './queues/bullmq';
import { createRedisServices } from './redis';
import { createRepoSource } from './repo-source';
import { buildServer } from './server';
import { createPostgresStore } from './stores/postgres';
import { createGitHubOutboxDispatcher } from './github/dispatch';
import { createOutboxRelay, createPrScanWorker, createSandboxWorker } from './workers';

/**
 * `proofgate-server`.
 *
 * Boots migrations, the HTTP server and (unless `RUN_WORKERS=false`) the
 * BullMQ workers plus the outbox relay, then shuts everything down cleanly on
 * SIGINT/SIGTERM.
 */
async function main(): Promise<void> {
  const config = loadConfig();
  const logger = createLogger({ level: config.LOG_LEVEL });
  const migrateOnly = process.argv.includes('--migrate-only');

  const db = createDatabase({
    connectionString: config.DATABASE_URL,
    statementTimeoutMs: config.STATEMENT_TIMEOUT_MS,
    max: config.DB_POOL_MAX,
    logger,
  });

  const migrations = await runMigrations(db.pool, { logger });
  logger.info({ applied: migrations.applied, skipped: migrations.skipped }, 'migrations up to date');

  if (migrateOnly) {
    await db.close();
    return;
  }

  const redis = createRedisServices({ url: config.REDIS_URL, logger });
  const store = createPostgresStore(db);
  const metrics = createMetrics();

  const github = new GitHubClient({
    appId: config.GITHUB_APP_ID,
    privateKey: config.GITHUB_PRIVATE_KEY,
    token: config.GITHUB_TOKEN,
    apiBaseUrl: config.GITHUB_API_BASE_URL,
    logger,
  });
  if (!github.configured) {
    logger.warn(
      'GitHub credentials are not configured; webhook delivery of check runs and PR comments will fail loudly',
    );
  }

  const queues = createBullQueues({
    connection: redis.connections.client,
    logger,
    attempts: config.OUTBOX_MAX_ATTEMPTS > 0 ? 3 : 1,
  });

  const repoSource = createRepoSource({ config, github, logger });

  const workerDeps = {
    store,
    events: redis.events,
    repoSource,
    logger,
    metrics,
    dedup: redis.dedup,
  };

  const workers = config.RUN_WORKERS
    ? [
        createPrScanWorker({ ...workerDeps, connection: redis.connections.client, concurrency: config.WORKER_CONCURRENCY, queues, logger }),
        createSandboxWorker({
          ...workerDeps,
          connection: redis.connections.client,
          concurrency: 1,
          queues,
          logger,
          timeoutMs: config.VERIFY_TIMEOUT_MS,
        }),
      ]
    : [];

  const relay = createOutboxRelay({
    store,
    logger,
    metrics,
    dispatch: createGitHubOutboxDispatcher({ github, logger }),
    batchSize: config.OUTBOX_BATCH,
    maxAttempts: config.OUTBOX_MAX_ATTEMPTS,
    baseBackoffMs: config.OUTBOX_BASE_BACKOFF_MS,
    maxBackoffMs: config.OUTBOX_MAX_BACKOFF_MS,
    lockTimeoutMs: config.OUTBOX_LOCK_TIMEOUT_MS,
    pollMs: config.OUTBOX_POLL_MS,
  });
  if (config.RUN_WORKERS) relay.start();

  const app = await buildServer({
    config,
    store,
    redis,
    queues,
    logger,
    metrics,
    github,
    dbHealth: () => db.health(),
    redisHealth: () => redis.health(),
  });

  await app.listen({ host: config.HOST, port: config.PORT });
  logger.info({ host: config.HOST, port: config.PORT, workers: workers.length }, 'proofgate-server listening');

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'shutting down');

    await relay.stop().catch((error: unknown) => logger.error({ err: error }, 'outbox relay stop failed'));
    await Promise.allSettled(workers.map((worker) => worker.close()));
    await app.close().catch((error: unknown) => logger.error({ err: error }, 'server close failed'));
    await queues.close().catch((error: unknown) => logger.error({ err: error }, 'queue close failed'));
    await redis.close().catch((error: unknown) => logger.error({ err: error }, 'redis close failed'));
    await db.close().catch((error: unknown) => logger.error({ err: error }, 'database close failed'));

    logger.info('shutdown complete');
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('unhandledRejection', (reason) => {
    logger.error({ err: reason }, 'unhandled rejection');
  });
}

main().catch((error: unknown) => {
  // The logger may not exist yet (bad configuration), so also write to stderr.
  process.stderr.write(`proofgate-server failed to start: ${(error as Error).stack ?? String(error)}\n`);
  process.exit(1);
});
