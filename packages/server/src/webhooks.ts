import { createHmac, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { WebhookPayload } from '@proofgate/types';
import { rateLimited, unauthorized, validationError } from './errors';
import { dedupKey, repoRateLimitKey } from './redis/types';
import { newId } from './util/ids';
import type { RouteDeps } from './routes/deps';
import { scanJobData } from './routes/scans';

const WebhookSchema = z
  .object({
    action: z.string(),
    installation: z.object({ id: z.number() }).optional(),
    repository: z.object({
      id: z.number(),
      full_name: z.string().min(1),
      default_branch: z.string().optional(),
      private: z.boolean().optional(),
    }),
    pull_request: z
      .object({
        number: z.number().int().positive(),
        head: z.object({ sha: z.string().min(1), ref: z.string().min(1) }),
        base: z.object({ sha: z.string().min(1), ref: z.string().min(1) }),
        state: z.string(),
      })
      .optional(),
    sender: z.object({ id: z.number(), login: z.string() }).optional(),
  })
  .passthrough();

const SCAN_ACTIONS = new Set(['opened', 'synchronize', 'reopened', 'ready_for_review']);

/**
 * Constant-time `x-hub-signature-256` verification.
 *
 * `crypto.timingSafeEqual` throws on length mismatch, so lengths are compared
 * first; a non-hex header simply cannot match.
 */
export function verifyWebhookSignature(secret: string, raw: Buffer, header: string | undefined): boolean {
  if (!header || !header.startsWith('sha256=')) return false;

  const provided = Buffer.from(header.slice('sha256='.length), 'hex');
  const expected = createHmac('sha256', secret).update(raw).digest();

  if (provided.length === 0 || provided.length !== expected.length) return false;
  return timingSafeEqual(provided, expected);
}

export function signWebhookPayload(secret: string, raw: Buffer): string {
  return `sha256=${createHmac('sha256', secret).update(raw).digest('hex')}`;
}

export interface WebhookAccepted {
  accepted: boolean;
  scanId: string | null;
  deduplicated?: boolean;
  supersededScanId?: string | null;
  ignored?: boolean;
  event?: string;
}

export function registerWebhookRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const logger = deps.logger.child({ component: 'webhook' });

  app.post('/webhooks/github', async (request, reply) => {
    const event = String(request.headers['x-github-event'] ?? 'unknown');
    const delivery = String(request.headers['x-github-delivery'] ?? '');
    const secret = deps.config.GITHUB_WEBHOOK_SECRET;

    // An unverified webhook must never be processed; without a configured
    // secret nothing can be verified, so the endpoint refuses.
    if (!secret) {
      deps.metrics.webhookTotal.inc({ event, outcome: 'unconfigured' });
      throw unauthorized('webhook secret is not configured');
    }

    const raw = request.rawBody ?? Buffer.alloc(0);
    const signature = request.headers['x-hub-signature-256'];
    if (!verifyWebhookSignature(secret, raw, typeof signature === 'string' ? signature : undefined)) {
      deps.metrics.webhookTotal.inc({ event, outcome: 'bad_signature' });
      logger.warn({ event, delivery }, 'rejected a webhook with an invalid signature');
      throw unauthorized('invalid webhook signature');
    }

    // Only pull_request deliveries can start a scan; every other event is
    // acknowledged after the signature check without touching the payload
    // shape (a `ping` has neither `action` nor `repository`).
    if (event !== 'pull_request') {
      deps.metrics.webhookTotal.inc({ event, outcome: 'ignored' });
      return reply.code(202).send({ accepted: false, scanId: null, ignored: true, event } satisfies WebhookAccepted);
    }

    const parsed = WebhookSchema.safeParse(request.body);
    if (!parsed.success) {
      deps.metrics.webhookTotal.inc({ event, outcome: 'invalid_payload' });
      throw validationError(`invalid webhook payload: ${parsed.error.issues[0]?.message ?? 'schema mismatch'}`);
    }
    const payload = parsed.data as WebhookPayload;

    const pr = payload.pull_request;
    if (!pr || !SCAN_ACTIONS.has(payload.action)) {
      deps.metrics.webhookTotal.inc({ event, outcome: 'ignored' });
      return reply.code(202).send({ accepted: false, scanId: null, ignored: true, event } satisfies WebhookAccepted);
    }

    const rate = await deps.redis.rateLimiter.check(
      repoRateLimitKey(payload.repository.id),
      deps.config.RATE_LIMIT_MAX,
      deps.config.RATE_LIMIT_WINDOW_MS,
    );
    if (!rate.allowed) {
      deps.metrics.webhookTotal.inc({ event, outcome: 'rate_limited' });
      reply.header('retry-after', String(Math.max(1, Math.ceil(rate.resetMs / 1000))));
      throw rateLimited('too many webhook deliveries for this repository');
    }

    const repo = await deps.store.repos.upsertFromGithub({
      githubRepoId: payload.repository.id,
      fullName: payload.repository.full_name,
      defaultBranch: payload.repository.default_branch ?? null,
      isPrivate: payload.repository.private ?? false,
      installationId: payload.installation?.id ?? null,
    });

    const scanId = newId();
    const dedup = await deps.redis.dedup.reserve(
      dedupKey(repo.id, pr.number),
      { jobId: scanId, commitSha: pr.head.sha, scanId },
      deps.config.DEDUP_TTL_MS,
    );

    if (dedup.status === 'duplicate') {
      deps.metrics.webhookTotal.inc({ event, outcome: 'duplicate' });
      logger.info({ repoId: repo.id, prNumber: pr.number, scanId: dedup.previousScanId }, 'duplicate webhook ignored');
      const body: WebhookAccepted = {
        accepted: true,
        scanId: dedup.previousScanId,
        deduplicated: true,
      };
      return reply.code(202).send(body);
    }

    if (dedup.status === 'superseded' && dedup.previousScanId) {
      // The newer commit wins: cancel the queued job and retire its scan row.
      try {
        await deps.queues.scan.remove(dedup.previousJobId ?? dedup.previousScanId);
        await deps.store.scans.markSuperseded(dedup.previousScanId);
      } catch (error) {
        logger.warn({ err: error, scanId: dedup.previousScanId }, 'could not supersede the previous scan');
      }
    }

    const scan = await deps.store.scans.create({
      id: scanId,
      repoId: repo.id,
      prNumber: pr.number,
      commitSha: pr.head.sha,
      baseSha: pr.base.sha,
      headRef: pr.head.ref,
      baseRef: pr.base.ref,
      triggerType: 'pull_request',
    });

    deps.metrics.webhookTotal.inc({ event, outcome: 'accepted' });
    logger.info({ repoId: repo.id, prNumber: pr.number, scanId, delivery }, 'webhook accepted');

    // Respond first, enqueue afterwards: the HTTP contract promises 202 before
    // any analysis is scheduled.
    setImmediate(() => {
      void deps.queues.scan
        .add(scanJobData(scan, repo))
        .catch(async (error: unknown) => {
          logger.error({ err: error, scanId }, 'could not enqueue the scan job');
          await deps.store.scans.fail(scanId, [`enqueue failed: ${(error as Error).message}`]).catch(() => undefined);
        });
    });

    const body: WebhookAccepted = {
      accepted: true,
      scanId,
      ...(dedup.status === 'superseded' ? { supersededScanId: dedup.previousScanId } : {}),
    };
    return reply.code(202).send(body);
  });
}
