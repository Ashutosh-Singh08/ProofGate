import type { Finding, LLMProvider, SandboxRunner, SSEProgressEvent, VerificationResult, VerificationStatus } from '@proofgate/types';
import { createProvider, verifyFinding, type VerifyOptions } from '@proofgate/verifier';
import type { Logger } from '../logger';
import type { Metrics } from '../metrics';
import type { VerifyJobData } from '../queues/types';
import { verificationChannel, type EventBus } from '../redis/types';
import type { RepoSource } from '../repo-source/types';
import type { FindingRecord, Store, VerificationJobStatus } from '../stores/types';

export interface SandboxWorkerDeps {
  store: Store;
  events: EventBus;
  repoSource: RepoSource;
  logger: Logger;
  metrics?: Metrics;
  /** Injected in tests; defaults to the real `verifyFinding` from `@proofgate/verifier`. */
  verify?: (options: VerifyOptions) => Promise<VerificationResult>;
  /** Defaults to `createProvider()` (`disabled` unless `PROOFGATE_LLM` is set). */
  provider?: LLMProvider;
  sandbox?: SandboxRunner;
  timeoutMs?: number;
  linkNodeModules?: boolean;
}

export interface VerificationOutcome {
  jobId: string;
  scanId: string;
  findingId: string;
  status: VerificationJobStatus;
  attempts: number;
  summary: string;
  patchDiff: string;
  exploitTest: string;
  durationMs: number;
}

function toFinding(record: FindingRecord): Finding {
  const { scanId: _scanId, repoId: _repoId, verificationStatus: _status, patchDiff: _patch, createdAt: _createdAt, ...finding } = record;
  return finding;
}

/** Map a progress line from the verifier onto the documented SSE phases. */
export function phaseForProgressLine(line: string, current: SSEProgressEvent['phase']): SSEProgressEvent['phase'] {
  const text = line.toLowerCase();
  if (text.includes('exploit')) return 'exploit';
  if (text.includes('patch') || text.includes('apply')) return 'patch';
  if (text.includes('rescan') || text.includes('typecheck') || text.includes('tests')) return 'verify';
  return current;
}

function event(
  job: VerifyJobData,
  phase: SSEProgressEvent['phase'],
  percent: number,
  message: string,
): SSEProgressEvent {
  return {
    scanId: job.scanId,
    findingId: job.findingId,
    phase,
    progress: Math.max(0, Math.min(100, Math.round(percent))),
    message,
    ts: new Date().toISOString(),
  };
}

/**
 * Drive `FAIL -> PATCH -> PASS` for one finding.
 *
 * The verifier result is the only source of truth: the persisted status is the
 * status the sandbox actually reached (`SKIPPED` when nothing could be run),
 * never an optimistic guess.
 */
export async function runVerification(deps: SandboxWorkerDeps, job: VerifyJobData): Promise<VerificationOutcome> {
  const { store, events, logger } = deps;
  const log = logger.child({ jobId: job.jobId, scanId: job.scanId, findingId: job.findingId });
  const channel = verificationChannel(job.jobId);
  const verify = deps.verify ?? verifyFinding;

  const verification = await store.verifications.get(job.jobId);
  if (!verification) throw new Error(`verification ${job.jobId} does not exist`);

  const finding = await store.findings.get(job.findingId);
  if (!finding) {
    await store.verifications.update(job.jobId, { status: 'failed', summary: `finding ${job.findingId} no longer exists` });
    await events.publish(channel, event(job, 'error', 100, `finding ${job.findingId} no longer exists`));
    throw new Error(`finding ${job.findingId} does not exist`);
  }

  await store.verifications.update(job.jobId, { status: 'running' });
  await events.publish(channel, event(job, 'queued', 5, 'preparing the sandbox'));

  let materialized: Awaited<ReturnType<RepoSource['materialize']>> | null = null;
  let phase: SSEProgressEvent['phase'] = 'exploit';
  let percent = 15;

  try {
    materialized = await deps.repoSource.materialize({
      repoFullName: job.repoFullName,
      installationId: job.installationId,
      commitSha: job.commitSha,
      baseSha: null,
      headRef: null,
      baseRef: null,
    });

    await events.publish(channel, event(job, phase, percent, 'running the exploit test before the patch'));

    const result = await verify({
      rootDir: materialized.rootDir,
      finding: toFinding(finding),
      provider: deps.provider ?? createProvider(),
      ...(deps.sandbox ? { sandbox: deps.sandbox } : {}),
      applyStagedDiff: false,
      linkNodeModules: deps.linkNodeModules ?? true,
      ...(deps.timeoutMs === undefined ? {} : { timeoutMs: deps.timeoutMs }),
      onProgress: (line) => {
        phase = phaseForProgressLine(line, phase);
        percent = Math.min(95, percent + 5);
        void events.publish(channel, event(job, phase, percent, line.slice(0, 200)));
      },
    });

    const patchDiff = result.patchDiff.length > 0 ? result.patchDiff : null;

    await store.verifications.update(job.jobId, {
      status: result.status,
      attempts: result.attempts,
      summary: result.summary,
      patchDiff: result.patchDiff,
      exploitTest: result.exploitTestSource,
      logs: result.logs,
    });

    await store.findings.setVerification(job.findingId, {
      status: result.status as VerificationStatus,
      patchDiff,
    });

    deps.metrics?.verificationTotal.inc({ status: result.status });

    await events.publish(
      channel,
      result.status === 'ERROR'
        ? event(job, 'error', 100, result.summary)
        : event(job, 'done', 100, `${result.status}: ${result.summary}`),
    );

    log.info({ status: result.status, attempts: result.attempts, durationMs: result.durationMs }, 'verification finished');

    return {
      jobId: job.jobId,
      scanId: job.scanId,
      findingId: job.findingId,
      status: result.status,
      attempts: result.attempts,
      summary: result.summary,
      patchDiff: result.patchDiff,
      exploitTest: result.exploitTestSource,
      durationMs: result.durationMs,
    };
  } catch (error) {
    const message = (error as Error).message;
    await store.verifications.update(job.jobId, { status: 'failed', summary: message });
    await events.publish(channel, event(job, 'error', 100, message));
    log.error({ err: error }, 'verification crashed');
    throw error;
  } finally {
    if (materialized) {
      try {
        await materialized.release();
      } catch (error) {
        log.warn({ err: error }, 'could not release the materialised repository');
      }
    }
  }
}
