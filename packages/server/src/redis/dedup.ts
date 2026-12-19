import type Redis from 'ioredis';
import type { DedupResult, DedupService, DedupStatus } from './types';

function parseStatus(value: unknown): DedupStatus {
  const text = Array.isArray(value) ? String(value[0]) : String(value);
  return text === 'duplicate' || text === 'superseded' ? text : 'fresh';
}

/**
 * Redis dedup backed by `dedup.lua` / `dedup-release.lua`.
 *
 * The Lua script does the read-compare-write atomically, so two webhooks for
 * the same PR arriving in the same millisecond cannot both believe they own
 * the slot.
 */
export function createRedisDedup(client: Redis, reserveScript: string, releaseScript: string): DedupService {
  return {
    async reserve(key, job, ttlMs): Promise<DedupResult> {
      const raw = (await client.eval(
        reserveScript,
        1,
        key,
        job.jobId,
        job.commitSha,
        job.scanId,
        String(ttlMs),
      )) as unknown;

      const values = Array.isArray(raw) ? raw.map((entry) => String(entry)) : [];
      const previousJobId = values[1] ? values[1] : null;
      const previousScanId = values[2] ? values[2] : null;
      const previousCommitSha = values[3] ? values[3] : null;

      return {
        status: parseStatus(values[0]),
        previousJobId: previousJobId === '' ? null : previousJobId,
        previousScanId: previousScanId === '' ? null : previousScanId,
        previousCommitSha: previousCommitSha === '' ? null : previousCommitSha,
      };
    },
    async release(key, jobId): Promise<boolean> {
      const raw = (await client.eval(releaseScript, 1, key, jobId)) as unknown;
      return Number(raw) === 1;
    },
  };
}
