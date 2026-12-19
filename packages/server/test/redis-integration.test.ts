import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import Redis from 'ioredis';
import { createLogger } from '../src/logger';
import { createRedisServices, type RedisServices } from '../src/redis';
import { createRedisConnections } from '../src/redis/client';
import { createRedisEventBus } from '../src/redis/pubsub';
import type { SSEProgressEvent } from '@proofgate/types';

const REDIS_URL = process.env.PROOFGATE_TEST_REDIS_URL ?? 'redis://127.0.0.1:6379';
const logger = createLogger({ level: 'silent' });

/** Every key this suite writes is prefixed so a shared Redis is never disturbed. */
const PREFIX = `pg:test:${process.pid}:${Date.now()}:`;
const key = (name: string): string => `${PREFIX}${name}`;

/** Poll a condition instead of sleeping a fixed amount (keeps the suite stable under load). */
async function waitFor(condition: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`condition was still false after ${timeoutMs} ms`);
}

/** Handlers receive parsed JSON, so compare by value, never by reference. */
function has(list: SSEProgressEvent[], event: SSEProgressEvent): boolean {
  return list.some((item) => JSON.stringify(item) === JSON.stringify(event));
}

async function probe(): Promise<boolean> {
  const client = new Redis(REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1, connectTimeout: 2_000 });
  try {
    await client.connect();
    const pong = await client.ping();
    return pong === 'PONG';
  } catch {
    return false;
  } finally {
    client.disconnect();
  }
}

const available = await probe();
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[redis-integration] Redis is not reachable at ${REDIS_URL}; the suite is skipped`);
}

describe.skipIf(!available)('Redis integration (real server)', () => {
  let redis: RedisServices & { connections: ReturnType<typeof createRedisConnections> };
  let raw: Redis;

  beforeAll(() => {
    redis = createRedisServices({ url: REDIS_URL, logger });
    raw = redis.connections.client;
  });

  afterAll(async () => {
    if (raw) {
      // Delete only this suite's keys; never FLUSHDB.
      let cursor = '0';
      do {
        const [next, keys] = await raw.scan(cursor, 'MATCH', `${PREFIX}*`, 'COUNT', 200);
        cursor = next;
        if (keys.length > 0) await raw.del(...keys);
      } while (cursor !== '0');
    }
    if (redis) await redis.close();
  }, 30_000);

  it('reports health through the real connection', async () => {
    expect(await redis.health()).toBe(true);
  });

  it('dedup.lua reserves, duplicates and supersedes a queued PR scan', async () => {
    const slot = key('dedup:pr:1');

    const fresh = await redis.dedup.reserve(slot, { jobId: 'job-1', commitSha: 'sha-1', scanId: 'scan-1' }, 60_000);
    expect(fresh).toEqual({ status: 'fresh', previousJobId: null, previousScanId: null, previousCommitSha: null });

    const duplicate = await redis.dedup.reserve(slot, { jobId: 'job-2', commitSha: 'sha-1', scanId: 'scan-2' }, 60_000);
    expect(duplicate.status).toBe('duplicate');
    expect(duplicate.previousJobId).toBe('job-1');
    expect(duplicate.previousScanId).toBe('scan-1');

    // The duplicate did not take the slot over: the original owner still holds it.
    const state = await raw.hgetall(slot);
    expect(state).toEqual({ job_id: 'job-1', commit_sha: 'sha-1', scan_id: 'scan-1' });
    expect(await redis.dedup.release(slot, 'job-2')).toBe(false);

    const superseded = await redis.dedup.reserve(slot, { jobId: 'job-3', commitSha: 'sha-2', scanId: 'scan-3' }, 60_000);
    expect(superseded.status).toBe('superseded');
    expect(superseded.previousJobId).toBe('job-1');
    expect(superseded.previousCommitSha).toBe('sha-1');

    expect((await raw.hgetall(slot)).job_id).toBe('job-3');

    expect(await redis.dedup.release(slot, 'job-3')).toBe(true);
    expect(await raw.exists(slot)).toBe(0);
  });

  it('dedup.lua is atomic under concurrent webhooks', async () => {
    const slot = key('dedup:concurrent');

    const results = await Promise.all(
      Array.from({ length: 5 }, (_value, index) =>
        redis.dedup.reserve(slot, { jobId: `job-${index}`, commitSha: 'same-sha', scanId: `scan-${index}` }, 60_000),
      ),
    );

    const fresh = results.filter((result) => result.status === 'fresh');
    const duplicates = results.filter((result) => result.status === 'duplicate');
    expect(fresh).toHaveLength(1);
    expect(duplicates).toHaveLength(4);
    for (const duplicate of duplicates) {
      expect(duplicate.previousJobId).toBe(fresh[0]!.previousJobId ?? (await raw.hget(slot, 'job_id')));
    }
  });

  it('dedup slots expire', async () => {
    const slot = key('dedup:ttl');
    await redis.dedup.reserve(slot, { jobId: 'job', commitSha: 'sha', scanId: 'scan' }, 50);
    expect(await raw.exists(slot)).toBe(1);

    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(await raw.exists(slot)).toBe(0);

    const afterExpiry = await redis.dedup.reserve(slot, { jobId: 'other', commitSha: 'other', scanId: 'other' }, 1_000);
    expect(afterExpiry.status).toBe('fresh');
  });

  it('the sliding-window rate limiter enforces an exact window', async () => {
    const bucket = key('ratelimit:repo:1');

    const first = await redis.rateLimiter.check(bucket, 3, 1_000);
    const second = await redis.rateLimiter.check(bucket, 3, 1_000);
    const third = await redis.rateLimiter.check(bucket, 3, 1_000);
    expect([first.allowed, second.allowed, third.allowed]).toEqual([true, true, true]);
    expect(first.remaining).toBe(2);
    expect(third.remaining).toBe(0);
    expect(third.used).toBe(3);

    const fourth = await redis.rateLimiter.check(bucket, 3, 1_000);
    expect(fourth.allowed).toBe(false);
    expect(fourth.remaining).toBe(0);
    expect(fourth.resetMs).toBeGreaterThan(0);
    expect(fourth.resetMs).toBeLessThanOrEqual(1_000);

    // A sliding window (not a fixed bucket): after the window passes, requests
    // are allowed again without any explicit reset.
    await new Promise((resolve) => setTimeout(resolve, 1_100));
    const afterWindow = await redis.rateLimiter.check(bucket, 3, 1_000);
    expect(afterWindow.allowed).toBe(true);
    expect(afterWindow.used).toBe(1);
  });

  it('a short window blocks until the limiter reports the reset time has passed', async () => {
    const bucket = key('ratelimit:short');

    const first = await redis.rateLimiter.check(bucket, 1, 600);
    expect(first.allowed).toBe(true);

    const denied = await redis.rateLimiter.check(bucket, 1, 600);
    expect(denied.allowed).toBe(false);
    expect(denied.resetMs).toBeGreaterThan(0);
    expect(denied.resetMs).toBeLessThanOrEqual(600);

    // Wait exactly as long as the limiter says the window needs.
    await new Promise((resolve) => setTimeout(resolve, denied.resetMs + 80));
    expect((await redis.rateLimiter.check(bucket, 1, 600)).allowed).toBe(true);
  });

  it('caches repository policy with a TTL and invalidates it', async () => {
    const repoId = key('policy:repo');
    const config = {
      schemaVersion: 1 as const,
      publicRoutes: [],
      authMiddleware: [],
      sanitizerCalls: [],
      ignore: [],
      disabledRules: ['ssrf'],
      severityOverrides: {},
      maxFiles: 12,
      maxDepth: 3,
    };

    expect(await redis.policyCache.get(repoId)).toBeNull();

    await redis.policyCache.set(repoId, config, 500);
    expect(await redis.policyCache.get(repoId)).toEqual(config);

    const ttl = await raw.pttl(`pg:policy:${repoId}`);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(500);

    await redis.policyCache.invalidate(repoId);
    expect(await redis.policyCache.get(repoId)).toBeNull();

    await redis.policyCache.set(repoId, config, 60);
    await new Promise((resolve) => setTimeout(resolve, 120));
    expect(await redis.policyCache.get(repoId)).toBeNull();
  });

  it('fans a published event out to every subscriber', async () => {
    const channel = `${key('channel:scan')}:${randomUUID()}`;
    const other = createRedisServices({ url: REDIS_URL, logger });

    const receivedA: SSEProgressEvent[] = [];
    const receivedB: SSEProgressEvent[] = [];

    const unsubscribeA = await redis.events.subscribe(channel, (event) => receivedA.push(event));
    const unsubscribeB = await other.events.subscribe(channel, (event) => receivedB.push(event));

    /**
     * Wait until both buses have proven their subscriber socket delivers.
     *
     * This is the invariant the bus actually guarantees. It does not claim
     * that the first publish after `SUBSCRIBE` always arrives: measured on a
     * loaded box, a subscriber connection that failed its ready check while a
     * subscription was in flight came back `ready` and then received nothing,
     * while `PUBSUB NUMSUB` still counted it. `src/redis/pubsub.ts` detects
     * exactly that with a round-trip ping and reconnects, so the test waits for
     * the round trip instead of for a command reply.
     */
    const deadline = Date.now() + 20_000;
    while (Date.now() < deadline) {
      if (redis.events.stats?.().healthy === true && other.events.stats?.().healthy === true) break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    expect(redis.events.stats?.().healthy).toBe(true);
    expect(other.events.stats?.().healthy).toBe(true);

    const event: SSEProgressEvent = {
      scanId: 'scan-1',
      phase: 'scanning',
      progress: 42,
      message: 'indexed 12 files',
      ts: new Date().toISOString(),
    };
    await redis.events.publish(channel, event);
    await waitFor(() => has(receivedA, event) && has(receivedB, event), 5_000);

    // Fan-out: the same event on both sides, nothing delivered twice.
    expect(receivedA).toEqual([event]);
    expect(receivedB).toEqual([event]);

    await unsubscribeA();
    const beforeA = receivedA.length;
    const done: SSEProgressEvent = { ...event, phase: 'done', progress: 100, message: 'done' };
    await redis.events.publish(channel, done);
    await waitFor(() => has(receivedB, done), 5_000);

    // Unsubscribed A must not receive anything new; B still does.
    expect(receivedA.length).toBe(beforeA);
    expect(receivedB).toEqual([event, done]);

    await unsubscribeB();
    await other.close();
  }, 60_000);

  it('recovers after the subscriber connection drops', async () => {
    const channel = `${key('channel:reconnect')}:${randomUUID()}`;
    const other = createRedisServices({ url: REDIS_URL, logger });
    const received: SSEProgressEvent[] = [];

    await other.events.subscribe(channel, (event) => received.push(event));
    await waitFor(() => other.events.stats?.().healthy === true, 20_000);
    const resubscribesBefore = other.events.stats?.().resubscribes ?? 0;

    // Drop the socket. The bus must re-subscribe on `ready` and prove the new
    // socket delivers, otherwise this connection would never receive anything.
    other.connections.subscriber.disconnect(true);
    await waitFor(() => (other.events.stats?.().resubscribes ?? 0) > resubscribesBefore, 20_000);
    await waitFor(() => other.events.stats?.().healthy === true, 20_000);

    const event: SSEProgressEvent = {
      scanId: 'scan-reconnect',
      phase: 'scanning',
      progress: 10,
      message: 'after reconnect',
      ts: new Date().toISOString(),
    };
    await other.events.publish(channel, event);
    await waitFor(() => has(received, event), 5_000);

    expect(received).toEqual([event]);
    await other.close();
  }, 60_000);

  it('surfaces an error instead of registering a handler that can never fire', async () => {
    const connections = createRedisConnections(REDIS_URL, logger);
    const bus = createRedisEventBus(connections.client, connections.subscriber);
    connections.subscriber.disconnect(false);
    await new Promise((resolve) => setTimeout(resolve, 50));

    await expect(bus.subscribe('pg:test:never', () => undefined)).rejects.toBeTruthy();
    expect(bus.stats?.().channels).toBe(0);
    await connections.close();
  }, 30_000);
});
