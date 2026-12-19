import { randomUUID } from 'node:crypto';
import type Redis from 'ioredis';
import type { RateLimiter, RateLimitResult } from './types';

/**
 * Sliding-window rate limiter backed by `rate-limit.lua`.
 *
 * A sorted set of hit timestamps is trimmed to the window on every call, so
 * the limit is exact rather than "fixed bucket that can double at a boundary".
 */
export function createRedisRateLimiter(client: Redis, script: string): RateLimiter {
  return {
    async check(key, limit, windowMs): Promise<RateLimitResult> {
      const raw = (await client.eval(
        script,
        1,
        key,
        String(Date.now()),
        String(windowMs),
        String(limit),
        randomUUID(),
      )) as unknown;

      const values = Array.isArray(raw) ? raw.map((entry) => Number(entry)) : [0, 0, 0, 0];
      return {
        allowed: values[0] === 1,
        remaining: values[1] ?? 0,
        resetMs: values[2] ?? 0,
        used: values[3] ?? 0,
        limit,
      };
    },
  };
}
