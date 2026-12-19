import { gzipSync } from 'node:zlib';
import { z } from 'zod';
import { validationError } from '../errors';
import type { Logger } from '../logger';
import type { OutboxDispatcher } from '../workers/outbox-relay';
import { splitFullName, type GitHubClient } from './client';

const CheckRunPayload = z.object({
  scanId: z.string().min(1),
  repoFullName: z.string().min(1),
  installationId: z.number().int().optional(),
  commitSha: z.string().min(1),
  gateStatus: z.enum(['BLOCK', 'WARN', 'PASS', 'ERROR']),
  title: z.string().optional(),
  summary: z.string().optional(),
});

const PrCommentPayload = z.object({
  repoFullName: z.string().min(1),
  installationId: z.number().int().optional(),
  prNumber: z.number().int().positive(),
  marker: z.string().min(1),
  markdown: z.string().min(1),
});

const SarifPayload = z.object({
  repoFullName: z.string().min(1),
  installationId: z.number().int().optional(),
  commitSha: z.string().min(1),
  ref: z.string().min(1),
  sarif: z.string().min(1),
});

export function checkRunConclusion(gateStatus: 'BLOCK' | 'WARN' | 'PASS' | 'ERROR'): 'success' | 'neutral' | 'failure' {
  if (gateStatus === 'PASS') return 'success';
  if (gateStatus === 'WARN') return 'neutral';
  return 'failure';
}

export interface DispatcherOptions {
  github: GitHubClient;
  logger: Logger;
}

/**
 * Deliver outbox events to GitHub.
 *
 * Any failure (including `GitHubNotConfiguredError`) propagates to the relay,
 * which retries with exponential backoff and finally marks the event `dead` —
 * a delivery is never reported as done unless GitHub actually accepted it.
 */
export function createGitHubOutboxDispatcher(options: DispatcherOptions): OutboxDispatcher {
  const { github, logger } = options;

  return async (event) => {
    switch (event.eventType) {
      case 'check_run': {
        const parsed = CheckRunPayload.safeParse(event.payload);
        if (!parsed.success) throw validationError(`check_run payload: ${parsed.error.issues[0]?.message}`);
        const payload = parsed.data;
        const { owner, repo } = splitFullName(payload.repoFullName);

        const result = await github.createCheckRun({
          owner,
          repo,
          name: 'ProofGate',
          headSha: payload.commitSha,
          status: 'completed',
          conclusion: checkRunConclusion(payload.gateStatus),
          title: payload.title ?? `ProofGate ${payload.gateStatus}`,
          summary: payload.summary ?? '',
          externalId: payload.scanId,
          ...(payload.installationId === undefined ? {} : { installationId: payload.installationId }),
        });
        logger.info({ eventId: event.id, checkRunId: result.id }, 'check run published');
        return;
      }

      case 'pr_comment': {
        const parsed = PrCommentPayload.safeParse(event.payload);
        if (!parsed.success) throw validationError(`pr_comment payload: ${parsed.error.issues[0]?.message}`);
        const payload = parsed.data;
        const { owner, repo } = splitFullName(payload.repoFullName);

        const result = await github.upsertPrComment({
          owner,
          repo,
          issueNumber: payload.prNumber,
          body: payload.markdown,
          marker: payload.marker,
          ...(payload.installationId === undefined ? {} : { installationId: payload.installationId }),
        });
        logger.info({ eventId: event.id, commentId: result.commentId, created: result.created }, 'pr comment published');
        return;
      }

      case 'sarif_upload': {
        const parsed = SarifPayload.safeParse(event.payload);
        if (!parsed.success) throw validationError(`sarif_upload payload: ${parsed.error.issues[0]?.message}`);
        const payload = parsed.data;
        const { owner, repo } = splitFullName(payload.repoFullName);

        const compressed = gzipSync(Buffer.from(payload.sarif, 'utf8')).toString('base64');
        const result = await github.uploadSarif({
          owner,
          repo,
          commitSha: payload.commitSha,
          ref: payload.ref,
          sarifGzipBase64: compressed,
          ...(payload.installationId === undefined ? {} : { installationId: payload.installationId }),
        });
        logger.info({ eventId: event.id, uploadId: result.id }, 'sarif uploaded');
        return;
      }

      case 'decision_sync':
        throw new Error('decision_sync has no delivery target in this deployment');

      default:
        throw new Error(`no dispatcher for outbox event type ${String(event.eventType)}`);
    }
  };
}
