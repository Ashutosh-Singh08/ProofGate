import { randomUUID } from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';
import fastifyCors from '@fastify/cors';
import fastifyJwt from '@fastify/jwt';
import type { ServerConfig } from './config';
import { loadConfig } from './config';
import { installErrorHandlers } from './errors';
import { GitHubClient } from './github/client';
import { OAuthClient } from './github/oauth';
import './http/types';
import { createLogger, type Logger } from './logger';
import { createMetrics, type Metrics } from './metrics';
import type { Queues } from './queues/types';
import type { DedupService, EventBus, PolicyCache, RateLimiter } from './redis/types';
import { registerRoutes } from './routes';
import type { Store } from './stores/types';
import { registerWebhookRoutes } from './webhooks';

export interface ServerRedis {
  dedup: DedupService;
  rateLimiter: RateLimiter;
  policyCache: PolicyCache;
  events: EventBus;
}

export interface BuildServerOptions {
  config?: ServerConfig;
  store: Store;
  redis: ServerRedis;
  queues: Queues;
  logger?: Logger;
  metrics?: Metrics;
  github?: GitHubClient;
  oauth?: OAuthClient;
  dbHealth?: () => Promise<boolean>;
  redisHealth?: () => Promise<boolean>;
  /** Extra `fetch` for the OAuth client (tests). */
  oauthFetch?: typeof fetch;
  /** Extra `fetch` for the sign-in repository sync (tests). */
  githubFetch?: typeof fetch;
}

export async function buildServer(options: BuildServerOptions): Promise<FastifyInstance> {
  const config = options.config ?? loadConfig();
  const logger = options.logger ?? createLogger({ level: config.LOG_LEVEL });
  const metrics = options.metrics ?? createMetrics({ collectDefault: false });

  const created = Fastify({
    loggerInstance: logger,
    trustProxy: false,
    bodyLimit: 25 * 1024 * 1024,
    genReqId: (request) => {
      const header = request.headers['x-request-id'];
      return typeof header === 'string' && header.length > 0 ? header : randomUUID();
    },
  });

  // `loggerInstance` narrows the logger type parameter; the route modules use
  // the default `FastifyInstance` shape, so the instance is widened once here.
  const app = created as unknown as FastifyInstance;

  await app.register(fastifyJwt, { secret: config.JWT_SECRET });

  if (config.CORS_ORIGIN) {
    await app.register(fastifyCors, {
      origin: config.CORS_ORIGIN.split(',').map((origin) => origin.trim()),
      credentials: true,
    });
  }

  // Keep the raw body for HMAC verification; the JSON parse happens here so a
  // malformed body still answers with the documented `validation` error.
  app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (request, body, done) => {
    const buffer = body as Buffer;
    request.rawBody = buffer;
    if (buffer.length === 0) {
      done(null, null);
      return;
    }
    try {
      done(null, JSON.parse(buffer.toString('utf8')));
    } catch (error) {
      const failure = error as Error & { statusCode?: number };
      failure.statusCode = 400;
      failure.message = `invalid JSON body: ${failure.message}`;
      done(failure, undefined);
    }
  });

  app.addHook('onRequest', async (request, reply) => {
    request.traceId = String(request.id);
    request.log = request.log.child({ traceId: request.traceId });
    // Echo the correlation id so a client (or a log search) can join the two.
    reply.header('x-request-id', request.traceId);
  });

  app.addHook('onResponse', async (request, reply) => {
    request.log.info(
      { method: request.method, url: request.url, statusCode: reply.statusCode, traceId: request.traceId },
      'request completed',
    );
  });

  installErrorHandlers(app, logger);

  const oauth =
    options.oauth ??
    new OAuthClient({
      clientId: config.GITHUB_CLIENT_ID,
      clientSecret: config.GITHUB_CLIENT_SECRET,
      oauthBaseUrl: config.GITHUB_OAUTH_BASE_URL,
      apiBaseUrl: config.GITHUB_API_BASE_URL,
      callbackUrl: config.GITHUB_CALLBACK_URL,
      ...(options.oauthFetch ? { fetchImpl: options.oauthFetch } : {}),
      logger,
    });

  const deps = {
    config,
    store: options.store,
    redis: options.redis,
    queues: options.queues,
    logger,
    metrics,
    oauth,
    ...(options.github ? { github: options.github } : {}),
    ...(options.githubFetch ? { githubFetch: options.githubFetch } : {}),
    dbHealth: options.dbHealth ?? (async () => true),
    redisHealth: options.redisHealth ?? (async () => true),
  };

  registerRoutes(app, deps);
  registerWebhookRoutes(app, deps);

  return app;
}
