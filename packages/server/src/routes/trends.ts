import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { assertRepoRole, requireAuth } from '../http/auth';
import { parseOrThrow } from '../http/validation';
import type { RouteDeps } from './deps';

const TrendQuerySchema = z
  .object({
    repoId: z.string().uuid(),
    days: z.coerce.number().int().min(1).max(365).default(30),
  })
  .passthrough();

export function registerTrendRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const authDeps = { app, store: deps.store };

  app.get('/api/trends', { preHandler: requireAuth(authDeps) }, async (request) => {
    const query = parseOrThrow<{ repoId: string; days: number }>(TrendQuerySchema, request.query, 'query string');
    await assertRepoRole(authDeps, query.repoId, request.authUser!.id, 'viewer');
    return deps.store.trends.get(query.repoId, query.days);
  });
}
