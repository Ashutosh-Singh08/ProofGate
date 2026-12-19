import { readAsset } from '../util/asset';
import type { Logger } from '../logger';
import { createRedisConnections, type RedisConnections } from './client';
import { createRedisDedup } from './dedup';
import { createRedisPolicyCache } from './policy-cache';
import { createRedisEventBus } from './pubsub';
import { createRedisRateLimiter } from './rate-limit';
import type { RedisServices } from './types';

export const DEDUP_SCRIPT_PATH = 'dedup.lua';
export const DEDUP_RELEASE_SCRIPT_PATH = 'dedup-release.lua';
export const RATE_LIMIT_SCRIPT_PATH = 'rate-limit.lua';

export function redisScripts(): { dedup: string; dedupRelease: string; rateLimit: string } {
  return {
    dedup: readAsset(`redis/${DEDUP_SCRIPT_PATH}`),
    dedupRelease: readAsset(`redis/${DEDUP_RELEASE_SCRIPT_PATH}`),
    rateLimit: readAsset(`redis/${RATE_LIMIT_SCRIPT_PATH}`),
  };
}

export interface RedisClientOptions {
  url: string;
  logger?: Logger;
  /** Reuse an existing pair of connections (the server boots them once). */
  connections?: RedisConnections;
}

/** Build every Redis-backed service over one command + one subscriber connection. */
export function createRedisServices(options: RedisClientOptions): RedisServices & { connections: RedisConnections } {
  const connections = options.connections ?? createRedisConnections(options.url, options.logger);
  const scripts = redisScripts();

  return {
    connections,
    dedup: createRedisDedup(connections.client, scripts.dedup, scripts.dedupRelease),
    rateLimiter: createRedisRateLimiter(connections.client, scripts.rateLimit),
    policyCache: createRedisPolicyCache(connections.client),
    events: createRedisEventBus(connections.client, connections.subscriber),
    health: () => connections.health(),
    async close(): Promise<void> {
      await connections.close();
    },
  };
}

export * from './types';
export { createRedisConnections } from './client';
export type { RedisConnections } from './client';
