import type { ProofGateConfig, SSEProgressEvent } from '@proofgate/types';
import type {
  DedupResult,
  DedupService,
  EventBus,
  EventHandler,
  PolicyCache,
  RateLimiter,
  RateLimitResult,
  RedisServices,
} from '../redis/types';

/**
 * In-memory twins of the Redis services.
 *
 * They implement the same contracts as `src/redis/*` (including the exact
 * semantics of `dedup.lua` and `rate-limit.lua`) so the routes and workers can
 * be tested through `fastify.inject()` without a Redis server.
 *
 * The event bus additionally keeps a small replay buffer per channel; the
 * Redis one cannot, which is why the SSE routes also emit a snapshot event.
 */

interface DedupSlot {
  jobId: string;
  commitSha: string;
  scanId: string;
  expiresAt: number;
}

export interface MemoryRedisServices extends RedisServices {
  /** Events published on a channel, oldest first (test introspection). */
  published(channel: string): SSEProgressEvent[];
  reset(): void;
}

export function createMemoryRedisServices(options: { replayBuffer?: number } = {}): MemoryRedisServices {
  const replayBuffer = options.replayBuffer ?? 50;
  const dedupSlots = new Map<string, DedupSlot>();
  const windows = new Map<string, number[]>();
  const policies = new Map<string, { config: ProofGateConfig; expiresAt: number }>();
  const handlers = new Map<string, Set<EventHandler>>();
  const history = new Map<string, SSEProgressEvent[]>();

  const dedup: DedupService = {
    async reserve(key, job, ttlMs): Promise<DedupResult> {
      const now = Date.now();
      const existing = dedupSlots.get(key);
      if (existing && existing.expiresAt <= now) dedupSlots.delete(key);
      const previous = dedupSlots.get(key);

      // A duplicate leaves the slot with its current owner, exactly like
      // `dedup.lua`.
      if (previous && previous.commitSha === job.commitSha) {
        return {
          status: 'duplicate',
          previousJobId: previous.jobId,
          previousScanId: previous.scanId,
          previousCommitSha: previous.commitSha,
        };
      }

      dedupSlots.set(key, {
        jobId: job.jobId,
        commitSha: job.commitSha,
        scanId: job.scanId,
        expiresAt: now + ttlMs,
      });

      if (!previous) {
        return { status: 'fresh', previousJobId: null, previousScanId: null, previousCommitSha: null };
      }
      return {
        status: 'superseded',
        previousJobId: previous.jobId,
        previousScanId: previous.scanId,
        previousCommitSha: previous.commitSha,
      };
    },
    async release(key, jobId) {
      const current = dedupSlots.get(key);
      if (current && current.jobId === jobId) {
        dedupSlots.delete(key);
        return true;
      }
      return false;
    },
  };

  const rateLimiter: RateLimiter = {
    async check(key, limit, windowMs): Promise<RateLimitResult> {
      const now = Date.now();
      const hits = (windows.get(key) ?? []).filter((timestamp) => timestamp > now - windowMs);
      windows.set(key, hits);

      if (hits.length >= limit) {
        const oldest = hits[0] ?? now;
        return {
          allowed: false,
          limit,
          remaining: 0,
          resetMs: Math.max(0, oldest + windowMs - now),
          used: hits.length,
        };
      }

      hits.push(now);
      return { allowed: true, limit, remaining: limit - hits.length, resetMs: windowMs, used: hits.length };
    },
  };

  const policyCache: PolicyCache = {
    async get(repoId) {
      const entry = policies.get(repoId);
      if (!entry) return null;
      if (entry.expiresAt <= Date.now()) {
        policies.delete(repoId);
        return null;
      }
      return structuredClone(entry.config);
    },
    async set(repoId, config, ttlMs) {
      policies.set(repoId, { config: structuredClone(config), expiresAt: Date.now() + ttlMs });
    },
    async invalidate(repoId) {
      policies.delete(repoId);
    },
  };

  const events: EventBus = {
    async publish(channel, event) {
      const buffer = history.get(channel) ?? [];
      buffer.push(structuredClone(event));
      if (buffer.length > replayBuffer) buffer.splice(0, buffer.length - replayBuffer);
      history.set(channel, buffer);

      const set = handlers.get(channel);
      if (!set) return;
      for (const handler of [...set]) {
        handler(structuredClone(event));
      }
    },
    async subscribe(channel, handler) {
      let set = handlers.get(channel);
      if (!set) {
        set = new Set<EventHandler>();
        handlers.set(channel, set);
      }
      set.add(handler);

      // Replay what was already published on this channel.
      for (const event of history.get(channel) ?? []) {
        handler(structuredClone(event));
      }

      let released = false;
      return async () => {
        if (released) return;
        released = true;
        handlers.get(channel)?.delete(handler);
      };
    },
    async close() {
      handlers.clear();
      history.clear();
    },
  };

  return {
    dedup,
    rateLimiter,
    policyCache,
    events,
    async health() {
      return true;
    },
    async close() {
      await events.close();
    },
    published(channel) {
      return (history.get(channel) ?? []).map((event) => structuredClone(event));
    },
    reset() {
      dedupSlots.clear();
      windows.clear();
      policies.clear();
      handlers.clear();
      history.clear();
    },
  };
}
