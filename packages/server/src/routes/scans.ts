import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { toMarkdown, toSarifJson } from '@proofgate/core';
import type { SSEProgressEvent } from '@proofgate/types';
import { internal, notFound } from '../errors';
import { assertRepoRole, requireAuth, requireRole, resolvers } from '../http/auth';
import { streamEvents } from '../http/sse';
import { pageQuery, parseOrThrow, uuidParam } from '../http/validation';
import type { ScanJobData } from '../queues/types';
import { scanChannel } from '../redis/types';
import { toFinding, toFindingDto, toScanResult, toScanSummary } from '../reporting';
import type { RepoRecord, ScanRecord } from '../stores/types';
import { encodeCursor } from '../util/cursor';
import type { RouteDeps } from './deps';

const CreateScanSchema = z
  .object({
    repoId: z.string().uuid(),
    prNumber: z.number().int().positive().optional(),
    commitSha: z.string().min(1).optional(),
    baseSha: z.string().min(1).optional(),
    headRef: z.string().min(1).optional(),
    baseRef: z.string().min(1).optional(),
  })
  .strict();

const ScanListQuerySchema = z.object({ repoId: z.string().uuid().optional() }).passthrough();

export function scanJobData(scan: ScanRecord, repo: RepoRecord): ScanJobData {
  return {
    scanId: scan.id,
    repoId: scan.repoId,
    repoFullName: repo.fullName,
    installationId: repo.installationId ?? 0,
    prNumber: scan.prNumber,
    commitSha: scan.commitSha,
    baseSha: scan.baseSha,
    headRef: scan.headRef,
    baseRef: scan.baseRef,
    triggerType: scan.triggerType,
  };
}

function snapshotEvent(scan: ScanRecord): SSEProgressEvent {
  const base = { scanId: scan.id, ts: new Date().toISOString() };
  switch (scan.status) {
    case 'completed':
      return { ...base, phase: 'done', progress: 100, message: scan.gateReason ?? 'scan completed' };
    case 'failed':
      return { ...base, phase: 'error', progress: 100, message: scan.warnings[0] ?? 'scan failed' };
    case 'superseded':
      return { ...base, phase: 'done', progress: 100, message: 'superseded by a newer commit' };
    case 'running':
      return { ...base, phase: 'scanning', progress: 10, message: 'scan running' };
    default:
      return { ...base, phase: 'queued', progress: 0, message: 'scan queued' };
  }
}

export function registerScanRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const authDeps = { app, store: deps.store };
  const auth = requireAuth(authDeps);
  const viewerOfScan = requireRole(authDeps, resolvers.fromScan(authDeps), 'viewer');

  app.get('/api/scans', { preHandler: auth }, async (request) => {
    const { limit, cursor } = pageQuery(request.query);
    const query = parseOrThrow<{ repoId?: string }>(ScanListQuerySchema, request.query, 'query string');
    const user = request.authUser!;

    if (query.repoId) {
      await assertRepoRole(authDeps, query.repoId, user.id, 'viewer');
    }

    const page = await deps.store.scans.list({
      repoId: query.repoId ?? null,
      userId: user.id,
      limit,
      cursor,
    });
    const last = page.items[page.items.length - 1];

    return {
      items: page.items.map(toScanSummary),
      nextCursor: page.hasMore && last ? encodeCursor({ createdAt: last.createdAt, id: last.id }) : null,
    };
  });

  app.post('/api/scans', { preHandler: auth }, async (request, reply) => {
    const body = parseOrThrow<z.infer<typeof CreateScanSchema>>(CreateScanSchema, request.body, 'body');
    const user = request.authUser!;

    await assertRepoRole(authDeps, body.repoId, user.id, 'reviewer');

    const repo = await deps.store.repos.findById(body.repoId);
    if (!repo) throw notFound('repository not found');

    const scan = await deps.store.scans.create({
      repoId: repo.id,
      prNumber: body.prNumber ?? null,
      commitSha: body.commitSha ?? 'HEAD',
      baseSha: body.baseSha ?? null,
      headRef: body.headRef ?? null,
      baseRef: body.baseRef ?? null,
      triggerType: 'manual',
    });

    try {
      await deps.queues.scan.add(scanJobData(scan, repo));
    } catch (error) {
      await deps.store.scans.fail(scan.id, [`could not enqueue the scan: ${(error as Error).message}`]);
      throw internal('could not enqueue the scan');
    }

    return reply.code(202).send({ scanId: scan.id, status: 'queued' });
  });

  app.get('/api/scans/:scanId', { preHandler: [auth, viewerOfScan] }, async (request) => {
    const scanId = uuidParam(request, 'scanId');
    const scan = await deps.store.scans.get(scanId);
    if (!scan) throw notFound('scan not found');

    const findings = await deps.store.findings.listByScan(scanId);

    return {
      scan: toScanSummary(scan),
      findings: findings.map(toFindingDto),
      warnings: scan.warnings,
    };
  });

  app.get('/api/scans/:scanId/sarif', { preHandler: [auth, viewerOfScan] }, async (request, reply) => {
    const scanId = uuidParam(request, 'scanId');
    const scan = await deps.store.scans.get(scanId);
    if (!scan) throw notFound('scan not found');

    const findings = (await deps.store.findings.listByScan(scanId)).map(toFinding);
    const sarif = toSarifJson(toScanResult(scan, findings));

    return reply.header('content-type', 'application/json; charset=utf-8').send(sarif);
  });

  app.get('/api/scans/:scanId/comment', { preHandler: [auth, viewerOfScan] }, async (request, reply) => {
    const scanId = uuidParam(request, 'scanId');
    const scan = await deps.store.scans.get(scanId);
    if (!scan) throw notFound('scan not found');

    const repo = await deps.store.repos.findById(scan.repoId);
    const findings = (await deps.store.findings.listByScan(scanId)).map(toFinding);
    const markdown = toMarkdown(toScanResult(scan, findings), {
      ...(repo ? { repo: repo.fullName } : {}),
      commitSha: scan.commitSha,
    });

    return reply.header('content-type', 'text/markdown; charset=utf-8').send(markdown);
  });

  app.get('/api/scans/:scanId/events', { preHandler: [auth, viewerOfScan] }, async (request, reply) => {
    const scanId = uuidParam(request, 'scanId');
    const scan = await deps.store.scans.get(scanId);
    if (!scan) throw notFound('scan not found');

    await streamEvents({
      request,
      reply,
      events: deps.redis.events,
      channel: scanChannel(scanId),
      initial: snapshotEvent(scan),
    });
  });
}
