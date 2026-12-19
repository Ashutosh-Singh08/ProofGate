import type { FastifyInstance } from 'fastify';
import type { SSEProgressEvent } from '@proofgate/types';
import { notFound } from '../errors';
import { requireAuth, requireRole, resolvers } from '../http/auth';
import { streamEvents } from '../http/sse';
import { stringParam, uuidParam } from '../http/validation';
import type { VerifyJobData } from '../queues/types';
import { verificationChannel } from '../redis/types';
import { newId } from '../util/ids';
import type { VerificationRecord } from '../stores/types';
import type { RouteDeps } from './deps';

function snapshotEvent(verification: VerificationRecord): SSEProgressEvent {
  const base = {
    scanId: verification.scanId,
    findingId: verification.findingId,
    ts: new Date().toISOString(),
  };
  if (verification.status === 'queued') {
    return { ...base, phase: 'queued', progress: 0, message: 'verification queued' };
  }
  if (verification.status === 'running') {
    return { ...base, phase: 'exploit', progress: 10, message: 'verification running' };
  }
  if (verification.status === 'ERROR' || verification.status === 'failed') {
    return { ...base, phase: 'error', progress: 100, message: verification.summary ?? 'verification failed' };
  }
  return { ...base, phase: 'done', progress: 100, message: verification.summary ?? verification.status };
}

export function registerVerificationRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const authDeps = { app, store: deps.store };
  const auth = requireAuth(authDeps);

  app.post(
    '/api/findings/:findingId/verify',
    { preHandler: [auth, requireRole(authDeps, resolvers.fromFinding(authDeps), 'reviewer')] },
    async (request, reply) => {
      // Finding ids are the engine's `CWE-89:1a2b3c…` identifiers, not uuids.
      const findingId = stringParam(request, 'findingId');
      const finding = await deps.store.findings.get(findingId);
      if (!finding) throw notFound('finding not found');

      const scan = await deps.store.scans.get(finding.scanId);
      if (!scan) throw notFound('scan not found');

      const repo = await deps.store.repos.findById(finding.repoId);
      if (!repo) throw notFound('repository not found');

      const jobId = newId();
      await deps.store.verifications.create({ jobId, scanId: finding.scanId, findingId, repoId: repo.id });

      const job: VerifyJobData = {
        jobId,
        scanId: finding.scanId,
        findingId,
        repoId: repo.id,
        repoFullName: repo.fullName,
        installationId: repo.installationId ?? 0,
        commitSha: scan.commitSha,
      };
      await deps.queues.verify.add(job);

      return reply.code(202).send({ jobId, status: 'queued' });
    },
  );

  app.get(
    '/api/verifications/:jobId',
    { preHandler: [auth, requireRole(authDeps, resolvers.fromVerification(authDeps), 'viewer')] },
    async (request) => {
      const jobId = uuidParam(request, 'jobId');
      const verification = await deps.store.verifications.get(jobId);
      if (!verification) throw notFound('verification not found');

      return {
        jobId: verification.jobId,
        scanId: verification.scanId,
        findingId: verification.findingId,
        status: verification.status,
        attempts: verification.attempts,
        summary: verification.summary,
        ...(verification.patchDiff === null ? {} : { patchDiff: verification.patchDiff }),
        ...(verification.exploitTest === null ? {} : { exploitTest: verification.exploitTest }),
        logs: verification.logs,
      };
    },
  );

  app.get(
    '/api/verifications/:jobId/events',
    { preHandler: [auth, requireRole(authDeps, resolvers.fromVerification(authDeps), 'viewer')] },
    async (request, reply) => {
      const jobId = uuidParam(request, 'jobId');
      const verification = await deps.store.verifications.get(jobId);
      if (!verification) throw notFound('verification not found');

      await streamEvents({
        request,
        reply,
        events: deps.redis.events,
        channel: verificationChannel(jobId),
        initial: snapshotEvent(verification),
      });
    },
  );
}
