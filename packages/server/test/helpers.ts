import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { loadConfig, type ServerConfig } from '../src/config';
import { OAuthClient, type GitHubUser } from '../src/github/oauth';
import { createLogger } from '../src/logger';
import { createMetrics } from '../src/metrics';
import { buildServer } from '../src/server';
import { createMemoryQueues, type MemoryQueues } from '../src/stores/memory-queue';
import { createMemoryRedisServices, type MemoryRedisServices } from '../src/stores/memory-redis';
import { createMemoryStore, type MemoryStore } from '../src/stores/memory';
import type { Finding } from '@proofgate/types';
import type { Role } from '../src/stores/types';
import { SESSION_COOKIE } from '../src/http/session';
import { signWebhookPayload } from '../src/webhooks';

export const TEST_JWT_SECRET = 'test-jwt-secret-value-0123456789';
export const TEST_WEBHOOK_SECRET = 'test-webhook-secret';

export interface TestContext {
  app: FastifyInstance;
  config: ServerConfig;
  store: MemoryStore;
  redis: MemoryRedisServices;
  queues: MemoryQueues;
  oauth: OAuthClient;
  close(): Promise<void>;
}

export interface TestServerOptions {
  env?: Record<string, string | undefined>;
  oauthFetch?: typeof fetch;
  githubFetch?: typeof fetch;
  dbHealth?: () => Promise<boolean>;
  redisHealth?: () => Promise<boolean>;
}

/**
 * No network from a test: the sign-in repository sync answers "not available"
 * unless the test injects its own `fetch`.
 */
const noGithubFetch = (async () =>
  new Response(JSON.stringify({ message: 'not stubbed' }), {
    status: 404,
    headers: { 'content-type': 'application/json' },
  })) as typeof fetch;

export async function createTestServer(options: TestServerOptions = {}): Promise<TestContext> {  const config = loadConfig({
    JWT_SECRET: TEST_JWT_SECRET,
    GITHUB_WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
    SESSION_TTL_SECONDS: '3600',
    OAUTH_STATE_TTL_SECONDS: '600',
    DASHBOARD_URL: '/dashboard',
    LOG_LEVEL: 'silent',
    ...options.env,
  });

  const store = createMemoryStore();
  const redis = createMemoryRedisServices();
  const queues = createMemoryQueues();
  const logger = createLogger({ level: 'silent' });
  const metrics = createMetrics({ collectDefault: false });

  // No default credentials: a test that wants the OAuth flow to work passes
  // GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET in `env`.
  const oauth = new OAuthClient({
    ...(config.GITHUB_CLIENT_ID ? { clientId: config.GITHUB_CLIENT_ID } : {}),
    ...(config.GITHUB_CLIENT_SECRET ? { clientSecret: config.GITHUB_CLIENT_SECRET } : {}),
    callbackUrl: config.GITHUB_CALLBACK_URL ?? 'http://127.0.0.1:8080/api/auth/github/callback',
    ...(options.oauthFetch ? { fetchImpl: options.oauthFetch } : {}),
    logger,
  });

  const app = await buildServer({
    config,
    store,
    redis,
    queues,
    logger,
    metrics,
    oauth,
    ...(options.oauthFetch ? { oauthFetch: options.oauthFetch } : {}),
    githubFetch: options.githubFetch ?? noGithubFetch,
    ...(options.dbHealth ? { dbHealth: options.dbHealth } : {}),
    ...(options.redisHealth ? { redisHealth: options.redisHealth } : {}),
  });

  return {
    app,
    config,
    store,
    redis,
    queues,
    oauth,
    async close() {
      await app.close();
    },
  };
}

export interface TestUser {
  id: string;
  username: string;
  avatarUrl: string | null;
  token: string;
  cookie: string;
}

export async function createUser(ctx: TestContext, username: string, githubId = Math.floor(Math.random() * 1e9)): Promise<TestUser> {
  const user = await ctx.store.users.upsertFromGithub({ githubId, username, avatarUrl: `https://avatars.example/${username}` });
  const token = ctx.app.jwt.sign(
    { sub: user.id, username: user.username, avatarUrl: user.avatarUrl },
    { expiresIn: 3600 },
  );
  return {
    id: user.id,
    username: user.username,
    avatarUrl: user.avatarUrl,
    token,
    cookie: `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
  };
}

export async function createRepo(
  ctx: TestContext,
  input: { fullName: string; githubRepoId?: number; installationId?: number | null },
): Promise<{ id: string; fullName: string }> {
  const repo = await ctx.store.repos.upsertFromGithub({
    githubRepoId: input.githubRepoId ?? Math.floor(Math.random() * 1e9),
    fullName: input.fullName,
    installationId: input.installationId ?? 42,
  });
  return { id: repo.id, fullName: repo.fullName };
}

export async function addMember(ctx: TestContext, repoId: string, userId: string, role: Role): Promise<void> {
  await ctx.store.repos.setMember(repoId, userId, role);
}

export function authHeaders(user: TestUser): Record<string, string> {
  return { authorization: `Bearer ${user.token}` };
}

export function cookieHeaders(user: TestUser): Record<string, string> {
  return { cookie: user.cookie };
}

/** A deterministic finding shaped exactly like `@proofgate/core` output. */
export function makeFinding(overrides: Partial<Finding> = {}): Finding {
  const base: Finding = {
    id: 'CWE-89:aaaaaaaaaaaa',
    ruleId: 'sqli',
    cwe: 'CWE-89',
    title: 'SQL injection in the orders lookup',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    status: 'newly_introduced',
    filePath: 'src/routes/orders.ts',
    startLine: 12,
    endLine: 18,
    symbolName: 'GET /api/orders/:id',
    astHash: 'a'.repeat(64),
    attackPath: [
      { step: 1, kind: 'route', label: 'GET /api/orders/:id', detail: 'unauthenticated route', filePath: 'src/routes/orders.ts', line: 10 },
      { step: 2, kind: 'sink', label: 'db.query', detail: 'argument 0 reaches the sink as TAINTED', filePath: 'src/routes/orders.ts', line: 14 },
    ],
    evidence: ['req.query.id is concatenated into the SQL string'],
    contextTrace: [{ filePath: 'src/routes/orders.ts', reason: 'changed file', distance: 0, direction: 'seed' }],
    gateAction: 'BLOCK',
    sinkType: 'SQL',
    routeId: 'route:GET /api/orders/:id',
    remediation: 'Use a parameterised query.',
  };
  return { ...base, ...overrides };
}

export interface WebhookDelivery {
  body: string;
  headers: Record<string, string>;
}

export function webhookDelivery(
  secret: string,
  payload: unknown,
  headers: Record<string, string> = {},
): WebhookDelivery {
  const body = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return {
    body,
    headers: {
      'content-type': 'application/json',
      'x-github-event': 'pull_request',
      'x-github-delivery': `delivery-${Math.random().toString(36).slice(2)}`,
      'x-hub-signature-256': signWebhookPayload(secret, Buffer.from(body, 'utf8')),
      ...headers,
    },
  };
}

export function pullRequestPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    action: 'opened',
    installation: { id: 99 },
    repository: { id: 1234, full_name: 'acme/api', default_branch: 'main', private: false },
    pull_request: {
      number: 7,
      head: { sha: 'head-sha-1', ref: 'feature/login' },
      base: { sha: 'base-sha-1', ref: 'main' },
      state: 'open',
    },
    sender: { id: 5, login: 'octocat' },
    ...overrides,
  };
}

/** Wait until `check` is truthy (used for the post-202 enqueue). */
export async function waitFor<T>(check: () => T | Promise<T>, timeoutMs = 2_000, intervalMs = 10): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value;
    last = value;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`condition not met within ${timeoutMs}ms (last value: ${JSON.stringify(last)})`);
}

/** A minimal fake `fetch` that answers from a routing table. */
export function fakeFetch(
  handler: (
    url: string,
    init: RequestInit,
  ) =>
    | { status?: number; body?: unknown; bytes?: Buffer; headers?: Record<string, string> }
    | Promise<{ status?: number; body?: unknown; bytes?: Buffer; headers?: Record<string, string> }>,
): { impl: typeof fetch; calls: Array<{ url: string; init: RequestInit }> } {
  const calls: Array<{ url: string; init: RequestInit }> = [];

  const impl = (async (input: Parameters<typeof fetch>[0], init: RequestInit = {}) => {
    const url = typeof input === 'string' ? input : input.toString();
    calls.push({ url, init });
    const result = await handler(url, init);
    const status = result.status ?? 200;
    const headers = new Headers(result.headers ?? {});
    if (result.bytes) {
      return new Response(new Uint8Array(result.bytes), { status, headers });
    }
    const bodyText =
      result.body === undefined ? '' : typeof result.body === 'string' ? result.body : JSON.stringify(result.body);
    return new Response(bodyText, { status, headers });
  }) as typeof fetch;

  return { impl, calls };
}

let generatedKey = '';

/**
 * A throwaway 2048-bit RSA key generated once per test process; it only
 * exercises the GitHub App JWT signing path and is not a credential.
 */
export function ensureTestKey(): string {
  if (generatedKey === '') {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    generatedKey = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  }
  return generatedKey;
}

export type { GitHubUser };

/* ------------------------------------------------------------ fixtures */

export interface FixtureRepo {
  rootDir: string;
  baseSha: string;
  headSha: string;
  cleanup(): void;
}

function git(args: string[], cwd: string): string {
  return execFileSync('git', ['-c', 'user.email=bot@proofgate.invalid', '-c', 'user.name=ProofGate', ...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

const BENIGN_APP = `const express = require('express');

const app = express();

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

module.exports = app;
`;

const VULNERABLE_ORDERS = `const express = require('express');
const { Pool } = require('pg');

const router = express.Router();
const pool = new Pool();

router.get('/api/orders/:id', async (req, res) => {
  const id = req.params.id;
  const result = await pool.query('SELECT * FROM orders WHERE id = ' + id);
  res.json(result.rows);
});

module.exports = router;
`;

/**
 * A real git repository with two commits: a benign base and a head commit that
 * introduces a SQL injection. Used by the worker tests so the engine analyses
 * an actual `git diff base...head`.
 */
export function createFixtureRepo(): FixtureRepo {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-fixture-repo-'));

  fs.writeFileSync(path.join(rootDir, 'package.json'), `${JSON.stringify({ name: 'fixture', private: true, version: '0.0.0' }, null, 2)}\n`);
  fs.mkdirSync(path.join(rootDir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(rootDir, 'src', 'app.js'), BENIGN_APP);

  git(['init', '--quiet'], rootDir);
  git(['add', '-A'], rootDir);
  git(['commit', '--quiet', '-m', 'base'], rootDir);
  const baseSha = git(['rev-parse', 'HEAD'], rootDir);

  fs.writeFileSync(path.join(rootDir, 'src', 'orders.js'), VULNERABLE_ORDERS);
  git(['add', '-A'], rootDir);
  git(['commit', '--quiet', '-m', 'add the insecure orders route'], rootDir);
  const headSha = git(['rev-parse', 'HEAD'], rootDir);

  return {
    rootDir,
    baseSha,
    headSha,
    cleanup() {
      fs.rmSync(rootDir, { recursive: true, force: true });
    },
  };
}
