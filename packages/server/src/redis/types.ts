import type { ProofGateConfig, SSEProgressEvent } from '@proofgate/types';

/** Redis-facing contracts, implemented by `src/redis/*` and by the in-memory test adapters. */

export type DedupStatus = 'fresh' | 'duplicate' | 'superseded';

export interface DedupResult {
  status: DedupStatus;
  /** The job that was queued before this call, when there was one. */
  previousJobId: string | null;
  previousScanId: string | null;
  previousCommitSha: string | null;
}

export interface DedupService {
  /**
   * Reserve the slot for a PR head commit.
   *
   * - `fresh` — nothing was queued, enqueue the new job.
   * - `duplicate` — the same commit is already queued, do not enqueue again.
   * - `superseded` — a different commit was queued; the newer commit wins and
   *   the caller must cancel `previousJobId`.
   */
  reserve(key: string, job: { jobId: string; commitSha: string; scanId: string }, ttlMs: number): Promise<DedupResult>;
  /** Clear the slot once the job that owns it has finished. */
  release(key: string, jobId: string): Promise<boolean>;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  /** Milliseconds until the window frees a slot. */
  resetMs: number;
  used: number;
}

export interface RateLimiter {
  /** Sliding window: at most `limit` hits per `windowMs`. */
  check(key: string, limit: number, windowMs: number): Promise<RateLimitResult>;
}

export interface PolicyCache {
  get(repoId: string): Promise<ProofGateConfig | null>;
  set(repoId: string, config: ProofGateConfig, ttlMs: number): Promise<void>;
  invalidate(repoId: string): Promise<void>;
}

export type EventHandler = (event: SSEProgressEvent) => void;

export interface EventBusStats {
  /** Channels with at least one handler right now. */
  channels: number;
  /** How many times the bus re-issued SUBSCRIBE after a reconnect. */
  resubscribes: number;
  /** How many round-trip delivery checks the bus has run. */
  verifications: number;
  /** How many of those checks did not come back, i.e. a dead delivery path. */
  unhealthy: number;
  /** Outcome of the most recent round-trip check; `null` before the first one. */
  healthy: boolean | null;
}

export interface EventBus {
  publish(channel: string, event: SSEProgressEvent): Promise<void>;
  /** Resolves with an unsubscribe function. */
  subscribe(channel: string, handler: EventHandler): Promise<() => Promise<void>>;
  /** Optional observability; implemented by the Redis bus, absent on the in-memory one. */
  stats?(): EventBusStats;
  close(): Promise<void>;
}

export interface RedisServices {
  dedup: DedupService;
  rateLimiter: RateLimiter;
  policyCache: PolicyCache;
  events: EventBus;
  health(): Promise<boolean>;
  close(): Promise<void>;
}

export function scanChannel(scanId: string): string {
  return `pg:scan:${scanId}`;
}

/** Dedup slot for one pull request; manual scans use `pr:0`. */
export function dedupKey(repoId: string, prNumber: number): string {
  return `pg:dedup:repo:${repoId}:pr:${prNumber}`;
}

/** Rate-limit bucket for one repository. */
export function repoRateLimitKey(githubRepoId: number | string): string {
  return `pg:ratelimit:repo:${githubRepoId}`;
}

export function verificationChannel(jobId: string): string {
  return `pg:verification:${jobId}`;
}
