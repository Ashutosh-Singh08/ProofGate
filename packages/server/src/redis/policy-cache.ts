import type { ProofGateConfig } from '@proofgate/types';
import type Redis from 'ioredis';
import type { PolicyCache } from './types';

const PREFIX = 'pg:policy:';

function key(repoId: string): string {
  return `${PREFIX}${repoId}`;
}

/** Repository configuration cache: one JSON blob per repository with a TTL. */
export function createRedisPolicyCache(client: Redis): PolicyCache {
  return {
    async get(repoId) {
      const raw = await client.get(key(repoId));
      if (!raw) return null;
      try {
        return JSON.parse(raw) as ProofGateConfig;
      } catch {
        await client.del(key(repoId));
        return null;
      }
    },
    async set(repoId, config, ttlMs) {
      await client.set(key(repoId), JSON.stringify(config), 'PX', Math.max(1, Math.floor(ttlMs)));
    },
    async invalidate(repoId) {
      await client.del(key(repoId));
    },
  };
}
