import type { GitHubClient } from '../github/client';
import type { OAuthClient } from '../github/oauth';
import type { Logger } from '../logger';
import type { Metrics } from '../metrics';
import type { Queues } from '../queues/types';
import type { DedupService, EventBus, PolicyCache, RateLimiter } from '../redis/types';
import type { Store } from '../stores/types';
import type { ServerConfig } from '../config';

/** Everything a route module needs; injected so tests can use in-memory adapters. */
export interface RouteDeps {
  config: ServerConfig;
  store: Store;
  redis: {
    dedup: DedupService;
    rateLimiter: RateLimiter;
    policyCache: PolicyCache;
    events: EventBus;
  };
  queues: Queues;
  logger: Logger;
  metrics: Metrics;
  oauth: OAuthClient;
  github?: GitHubClient;
  /** Extra `fetch` for the sign-in repository sync (tests). */
  githubFetch?: typeof fetch;
  dbHealth(): Promise<boolean>;
  redisHealth(): Promise<boolean>;
}
