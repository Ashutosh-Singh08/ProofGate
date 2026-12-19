import { z } from 'zod';

/**
 * Server configuration, read from the environment and validated with zod.
 *
 * Nothing here has a "pretend" default: the GitHub App / OAuth values are
 * optional and every GitHub call refuses to run without them.
 */
export const EnvSchema = z.object({
  NODE_ENV: z.string().default('development'),
  HOST: z.string().default('127.0.0.1'),
  PORT: z.coerce.number().int().min(0).max(65_535).default(8080),

  DATABASE_URL: z.string().min(1).default('postgres://proofgate:proofgate@127.0.0.1:5432/proofgate'),
  STATEMENT_TIMEOUT_MS: z.coerce.number().int().positive().default(15_000),
  DB_POOL_MAX: z.coerce.number().int().positive().default(10),

  REDIS_URL: z.string().min(1).default('redis://127.0.0.1:6379'),

  JWT_SECRET: z.string().min(16).default('proofgate-development-secret-change-me'),
  SESSION_TTL_SECONDS: z.coerce.number().int().positive().default(60 * 60 * 24 * 7),
  OAUTH_STATE_TTL_SECONDS: z.coerce.number().int().positive().default(600),
  /** Where the OAuth callback redirects once the session cookie is set. */
  DASHBOARD_URL: z.string().min(1).default('/dashboard'),
  COOKIE_SECURE: z
    .string()
    .optional()
    .transform((value) => value === 'true' || value === '1'),

  GITHUB_WEBHOOK_SECRET: z.string().min(1).optional(),
  GITHUB_CLIENT_ID: z.string().min(1).optional(),
  GITHUB_CLIENT_SECRET: z.string().min(1).optional(),
  GITHUB_APP_ID: z.coerce.number().int().positive().optional(),
  GITHUB_PRIVATE_KEY: z.string().min(1).optional(),
  GITHUB_TOKEN: z.string().min(1).optional(),
  GITHUB_API_BASE_URL: z.string().min(1).default('https://api.github.com'),
  GITHUB_OAUTH_BASE_URL: z.string().min(1).default('https://github.com'),
  GITHUB_CALLBACK_URL: z.string().min(1).optional(),

  RATE_LIMIT_MAX: z.coerce.number().int().positive().default(30),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  DEDUP_TTL_MS: z.coerce.number().int().positive().default(15 * 60_000),
  POLICY_CACHE_TTL_MS: z.coerce.number().int().positive().default(5 * 60_000),

  REPO_SOURCE: z.enum(['github-tarball', 'local-path']).default('github-tarball'),
  LOCAL_REPOS_DIR: z.string().min(1).optional(),
  /** `owner/name=/abs/path,owner/other=/abs/other` */
  LOCAL_REPOS: z.string().optional(),
  WORKDIR: z.string().min(1).default('.proofgate/server'),

  OUTBOX_POLL_MS: z.coerce.number().int().positive().default(1_000),
  OUTBOX_BATCH: z.coerce.number().int().positive().default(20),
  OUTBOX_MAX_ATTEMPTS: z.coerce.number().int().positive().default(5),
  OUTBOX_BASE_BACKOFF_MS: z.coerce.number().int().positive().default(1_000),
  OUTBOX_MAX_BACKOFF_MS: z.coerce.number().int().positive().default(5 * 60_000),
  OUTBOX_LOCK_TIMEOUT_MS: z.coerce.number().int().positive().default(60_000),

  WORKER_CONCURRENCY: z.coerce.number().int().positive().default(2),
  RUN_WORKERS: z
    .string()
    .optional()
    .transform((value) => value !== 'false' && value !== '0'),
  VERIFY_TIMEOUT_MS: z.coerce.number().int().positive().default(15_000),

  LOG_LEVEL: z.string().default('info'),
  /** Comma-separated allowed origins for browser requests (empty = no CORS). */
  CORS_ORIGIN: z.string().optional(),
});

export type ServerConfig = z.infer<typeof EnvSchema>;

export const SERVER_VERSION = '0.1.0';

/** Local-path repository map (`owner/name` -> absolute path). */
export function parseLocalRepos(raw: string | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!raw) return map;
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (trimmed.length === 0) continue;
    const split = trimmed.indexOf('=');
    if (split <= 0) continue;
    map.set(trimmed.slice(0, split).trim(), trimmed.slice(split + 1).trim());
  }
  return map;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  return EnvSchema.parse(env);
}

/** True when the GitHub App (or a static token) can be used. */
export function githubConfigured(config: ServerConfig): boolean {
  if (config.GITHUB_TOKEN) return true;
  return config.GITHUB_APP_ID !== undefined && Boolean(config.GITHUB_PRIVATE_KEY);
}

/** True when the OAuth login flow can be started. */
export function oauthConfigured(config: ServerConfig): boolean {
  return Boolean(config.GITHUB_CLIENT_ID && config.GITHUB_CLIENT_SECRET);
}
