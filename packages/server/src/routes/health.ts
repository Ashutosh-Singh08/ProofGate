import type { FastifyInstance } from 'fastify';
import { SERVER_VERSION } from '../config';
import type { RouteDeps } from './deps';

export function registerHealthRoutes(app: FastifyInstance, deps: RouteDeps): void {
  /**
   * Always 200: the response body reports what is reachable instead of failing
   * the request, so a dashboard can render a degraded state.
   */
  app.get('/api/health', async () => {
    const [db, redis] = await Promise.all([deps.dbHealth(), deps.redisHealth()]);
    return {
      ok: true,
      db: db ? ('up' as const) : ('down' as const),
      redis: redis ? ('up' as const) : ('down' as const),
      version: SERVER_VERSION,
    };
  });
}

export function registerMetricsRoute(app: FastifyInstance, deps: RouteDeps): void {
  app.get('/metrics', async (_request, reply) => {
    try {
      deps.metrics.outboxPending.set(await deps.store.outbox.countPending());
    } catch (error) {
      deps.logger.warn({ err: error }, 'could not refresh the outbox gauge');
    }
    const body = await deps.metrics.registry.metrics();
    return reply.header('content-type', deps.metrics.registry.contentType).send(body);
  });
}
