import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { DecisionTypeSchema, DriftStatusSchema } from '@proofgate/types';
import { notFound } from '../errors';
import { requireAuth, requireRole, resolvers } from '../http/auth';
import { parseOrThrow, uuidParam } from '../http/validation';
import type { RouteDeps } from './deps';

const CreateDecisionSchema = z
  .object({
    ruleCwe: z.string().min(1),
    filePath: z.string().min(1),
    symbolName: z.string().default(''),
    astHash: z.string().default(''),
    decisionType: DecisionTypeSchema,
    rationale: z.string().min(1),
    expiresAt: z.string().datetime({ offset: true }).nullable().optional(),
  })
  .strict();

const PatchDecisionSchema = z.object({ status: z.enum(['active', 'revoked']) }).strict();

const DecisionListQuerySchema = z
  .object({ status: DriftStatusSchema.optional() })
  .passthrough();

export function registerDecisionRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const authDeps = { app, store: deps.store };
  const auth = requireAuth(authDeps);
  const repoParam = async (request: Parameters<typeof uuidParam>[0]): Promise<string> => uuidParam(request, 'repoId');

  app.get(
    '/api/repos/:repoId/decisions',
    { preHandler: [auth, requireRole(authDeps, repoParam, 'viewer')] },
    async (request) => {
      const repoId = uuidParam(request, 'repoId');
      const query = parseOrThrow<{ status?: z.infer<typeof DriftStatusSchema> }>(
        DecisionListQuerySchema,
        request.query,
        'query string',
      );

      const items = await deps.store.decisions.list(repoId, query.status);
      return { items: items.map(({ repoId: _repoId, ...decision }) => decision) };
    },
  );

  app.post(
    '/api/repos/:repoId/decisions',
    { preHandler: [auth, requireRole(authDeps, repoParam, 'reviewer')] },
    async (request, reply) => {
      const repoId = uuidParam(request, 'repoId');
      const body = parseOrThrow<z.infer<typeof CreateDecisionSchema>>(CreateDecisionSchema, request.body, 'body');

      const repo = await deps.store.repos.findById(repoId);
      if (!repo) throw notFound('repository not found');

      const created = await deps.store.decisions.create(
        repoId,
        {
          ruleCwe: body.ruleCwe,
          filePath: body.filePath,
          symbolName: body.symbolName,
          astHash: body.astHash,
          decisionType: body.decisionType,
          rationale: body.rationale,
          expiresAt: body.expiresAt ?? null,
        },
        request.authUser!.username,
      );

      const { repoId: _repoId, ...decision } = created;
      return reply.code(201).send(decision);
    },
  );

  app.patch(
    '/api/decisions/:decisionId',
    { preHandler: [auth, requireRole(authDeps, resolvers.fromDecision(authDeps), 'reviewer')] },
    async (request) => {
      const decisionId = uuidParam(request, 'decisionId');
      const body = parseOrThrow<{ status: 'active' | 'revoked' }>(PatchDecisionSchema, request.body, 'body');

      const updated = await deps.store.decisions.updateStatus(decisionId, body.status);
      if (!updated) throw notFound('decision not found');

      const { repoId: _repoId, ...decision } = updated;
      return decision;
    },
  );
}
