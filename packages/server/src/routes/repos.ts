import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { ProofGateConfigSchema } from '@proofgate/types';
import { notFound } from '../errors';
import { requireAuth, requireRole } from '../http/auth';
import { pageQuery, parseOrThrow, uuidParam } from '../http/validation';
import { encodeCursor } from '../util/cursor';
import type { RouteDeps } from './deps';

const RepoPatchSchema = z.object({ config: ProofGateConfigSchema }).strict();

export function registerRepoRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const auth = requireAuth({ app, store: deps.store });
  const repoParam = async (request: Parameters<typeof uuidParam>[0]): Promise<string> => uuidParam(request, 'repoId');

  app.get('/api/repos', { preHandler: auth }, async (request) => {
    const { limit, cursor } = pageQuery(request.query);
    const user = request.authUser!;

    const page = await deps.store.repos.listForUser(user.id, { limit, cursor });
    const last = page.items[page.items.length - 1];

    return {
      items: page.items.map((item) => ({
        id: item.id,
        fullName: item.fullName,
        role: item.role,
        lastScanAt: item.lastScanAt,
        lastGateStatus: item.lastGateStatus,
      })),
      nextCursor: page.hasMore && last ? encodeCursor({ createdAt: last.createdAt, id: last.id }) : null,
    };
  });

  app.get(
    '/api/repos/:repoId',
    { preHandler: [auth, requireRole({ app, store: deps.store }, repoParam, 'viewer')] },
    async (request) => {
      const repo = await deps.store.repos.findById(uuidParam(request, 'repoId'));
      if (!repo) throw notFound('repository not found');

      return {
        id: repo.id,
        fullName: repo.fullName,
        role: request.repoRole!,
        config: repo.config,
        createdAt: repo.createdAt,
      };
    },
  );

  app.patch(
    '/api/repos/:repoId',
    { preHandler: [auth, requireRole({ app, store: deps.store }, repoParam, 'admin')] },
    async (request) => {
      const repoId = uuidParam(request, 'repoId');
      const body = parseOrThrow<{ config: z.infer<typeof ProofGateConfigSchema> }>(
        RepoPatchSchema,
        request.body,
        'body',
      );

      const updated = await deps.store.repos.updateConfig(repoId, body.config);
      if (!updated) throw notFound('repository not found');

      await deps.redis.policyCache.invalidate(repoId);

      return {
        id: updated.id,
        fullName: updated.fullName,
        role: request.repoRole!,
        config: updated.config,
        createdAt: updated.createdAt,
      };
    },
  );
}
