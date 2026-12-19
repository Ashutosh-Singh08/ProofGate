import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyze, PR_COMMENT_MARKER, toMarkdown } from '@proofgate/core';
import type { DecisionRecord, GateStatus, ScanMode, ScanResult, SSEProgressEvent } from '@proofgate/types';
import type { Logger } from '../logger';
import type { Metrics } from '../metrics';
import { dedupKey, scanChannel, type DedupService, type EventBus } from '../redis/types';
import type { RepoSource } from '../repo-source/types';
import type { ScanJobData } from '../queues/types';
import type { Store } from '../stores/types';
import type { ProofGateConfig } from '@proofgate/types';

export interface PrScanDeps {
  store: Store;
  events: EventBus;
  repoSource: RepoSource;
  logger: Logger;
  metrics?: Metrics;
  dedup?: DedupService;
  /** Parent directory for the temporary config/decision files. */
  workDir?: string;
}

export interface PrScanOutcome {
  scanId: string;
  repoId: string;
  gateStatus: GateStatus;
  findings: number;
  mode: ScanMode;
  rootDir: string;
  outboxEventIds: number[];
  durationMs: number;
  warnings: string[];
}

function progress(
  scanId: string,
  phase: SSEProgressEvent['phase'],
  percent: number,
  message: string,
  findingId?: string,
): SSEProgressEvent {
  return {
    scanId,
    ...(findingId ? { findingId } : {}),
    phase,
    progress: Math.max(0, Math.min(100, Math.round(percent))),
    message,
    ts: new Date().toISOString(),
  };
}

function toDecisionRecords(rows: Array<DecisionRecord & { repoId?: string }>): DecisionRecord[] {
  return rows.map((row) => ({
    schemaVersion: 1,
    id: row.id,
    ruleCwe: row.ruleCwe,
    filePath: row.filePath,
    symbolName: row.symbolName,
    astHash: row.astHash,
    decisionType: row.decisionType,
    rationale: row.rationale,
    decidedBy: row.decidedBy,
    createdAt: row.createdAt,
    expiresAt: row.expiresAt,
    status: row.status,
    ...(row.driftReason ? { driftReason: row.driftReason } : {}),
  }));
}

/**
 * Run one PR scan end to end with the real `@proofgate/core` engine and
 * persist the result.
 *
 * The scan row is expected to exist already (`queued`); this function moves it
 * to `running`, analyses the materialised repository, writes findings,
 * completes the scan, publishes SSE progress and enqueues the outbox events
 * (`check_run` always, `pr_comment` for pull requests).
 */
export async function runPrScan(deps: PrScanDeps, job: ScanJobData): Promise<PrScanOutcome> {
  const { store, events, logger } = deps;
  const log = logger.child({ scanId: job.scanId, repoId: job.repoId, traceId: job.scanId });
  const channel = scanChannel(job.scanId);

  const scan = await store.scans.get(job.scanId);
  if (!scan) {
    throw new Error(`scan ${job.scanId} does not exist`);
  }
  if (scan.status === 'superseded') {
    log.info('scan was superseded before it started');
    await events.publish(channel, progress(job.scanId, 'done', 100, 'superseded by a newer commit'));
    return {
      scanId: job.scanId,
      repoId: job.repoId,
      gateStatus: scan.gateStatus,
      findings: 0,
      mode: 'full',
      rootDir: '',
      outboxEventIds: [],
      durationMs: 0,
      warnings: ['superseded by a newer commit'],
    };
  }

  await store.scans.markRunning(job.scanId);
  await events.publish(channel, progress(job.scanId, 'scanning', 5, 'materialising repository'));

  const scratch = fs.mkdtempSync(path.join(deps.workDir ?? os.tmpdir(), 'pg-scan-'));
  let materialized: Awaited<ReturnType<RepoSource['materialize']>> | null = null;
  const warnings: string[] = [];

  try {
    const repo = await store.repos.findById(job.repoId);
    if (!repo) throw new Error(`repository ${job.repoId} does not exist`);

    materialized = await deps.repoSource.materialize({
      repoFullName: job.repoFullName,
      installationId: job.installationId,
      commitSha: job.commitSha,
      baseSha: job.baseSha,
      headRef: job.headRef,
      baseRef: job.baseRef,
    });

    await events.publish(
      channel,
      progress(job.scanId, 'scanning', 20, `analysing ${path.basename(materialized.rootDir)} (${materialized.mode})`),
    );

    // Server-side configuration and decision memory are materialised as files
    // because the engine reads them from disk; the repository tree is never
    // written to.
    const configPath = path.join(scratch, 'proofgate.config.json');
    const config: ProofGateConfig | Record<string, unknown> = repo.config ?? {};
    fs.writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, 'utf8');

    const decisionRows = await store.decisions.list(job.repoId);
    const decisionsPath = path.join(scratch, 'decisions.json');
    fs.writeFileSync(
      decisionsPath,
      `${JSON.stringify({ schemaVersion: 1, decisions: toDecisionRecords(decisionRows) }, null, 2)}\n`,
      'utf8',
    );

    const before = new Map(decisionRows.map((row) => [row.id, row.status]));

    let lastProgress = 0;
    const result: ScanResult = analyze({
      rootDir: materialized.rootDir,
      mode: materialized.mode,
      ...(materialized.baseRef ? { baseRef: materialized.baseRef } : {}),
      ...(materialized.headRef ? { headRef: materialized.headRef } : {}),
      configPath,
      decisionsPath,
      cacheDir: null,
      tsconfigPath: null,
      onProgress: (line) => {
        if (Date.now() - lastProgress < 250) return;
        lastProgress = Date.now();
        void events.publish(channel, progress(job.scanId, 'scanning', 40, line));
      },
    });

    const durationMs = result.durationMs;

    await store.findings.insertMany(job.scanId, job.repoId, result.findings, scan.createdAt);
    const completed = await store.scans.complete(job.scanId, {
      gateStatus: result.gateStatus,
      gateReason: result.gateReason,
      mode: result.mode,
      durationMs,
      filesTotal: result.filesTotal,
      filesRead: result.filesRead,
      routesScanned: result.routesScanned,
      countBlock: result.counts.block,
      countWarn: result.counts.warn,
      countPass: result.counts.pass,
      warnings: result.warnings,
    });

    // Decision memory mutates its file (drift/expiry); sync those flips back
    // to Postgres so the dashboard and the next scan agree.
    await syncDecisionStatuses(store, decisionsPath, before, log);

    const outboxEventIds: number[] = [];
    outboxEventIds.push(
      await store.outbox.enqueue({
        aggregateId: job.scanId,
        eventType: 'check_run',
        payload: {
          scanId: job.scanId,
          repoFullName: job.repoFullName,
          installationId: job.installationId,
          commitSha: job.commitSha,
          gateStatus: result.gateStatus,
          title: `ProofGate ${result.gateStatus}`,
          summary: result.gateReason,
          counts: result.counts,
        },
      }),
    );

    if (job.prNumber !== null && job.prNumber > 0) {
      const markdown = toMarkdown(result, { repo: job.repoFullName, commitSha: job.commitSha });
      outboxEventIds.push(
        await store.outbox.enqueue({
          aggregateId: `${job.repoFullName}#${job.prNumber}`,
          eventType: 'pr_comment',
          payload: {
            scanId: job.scanId,
            repoFullName: job.repoFullName,
            installationId: job.installationId,
            prNumber: job.prNumber,
            marker: PR_COMMENT_MARKER,
            markdown,
          },
        }),
      );
    }

    deps.metrics?.scansTotal.inc({ trigger_type: job.triggerType, gate_status: result.gateStatus });
    deps.metrics?.scanDuration.observe({ trigger_type: job.triggerType }, durationMs / 1000);

    await events.publish(
      channel,
      progress(job.scanId, 'done', 100, `${result.gateStatus}: ${result.findings.length} finding(s)`),
    );

    log.info(
      { gateStatus: result.gateStatus, findings: result.findings.length, durationMs, mode: result.mode },
      'scan completed',
    );

    return {
      scanId: job.scanId,
      repoId: job.repoId,
      gateStatus: completed?.gateStatus ?? result.gateStatus,
      findings: result.findings.length,
      mode: result.mode,
      rootDir: materialized.rootDir,
      outboxEventIds,
      durationMs,
      warnings: result.warnings,
    };
  } catch (error) {
    const message = (error as Error).message;
    warnings.push(message);
    await store.scans.fail(job.scanId, warnings);
    await events.publish(channel, progress(job.scanId, 'error', 100, message));
    log.error({ err: error }, 'scan failed');
    throw error;
  } finally {
    if (materialized) {
      try {
        await materialized.release();
      } catch (error) {
        log.warn({ err: error }, 'could not release the materialised repository');
      }
    }
    try {
      fs.rmSync(scratch, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
    if (deps.dedup) {
      try {
        await deps.dedup.release(dedupKey(job.repoId, job.prNumber ?? 0), job.scanId);
      } catch (error) {
        log.warn({ err: error }, 'could not release the dedup slot');
      }
    }
  }
}

async function syncDecisionStatuses(
  store: Store,
  decisionsPath: string,
  before: Map<string, string>,
  log: Logger,
): Promise<void> {
  let parsed: { decisions?: DecisionRecord[] };
  try {
    parsed = JSON.parse(fs.readFileSync(decisionsPath, 'utf8')) as { decisions?: DecisionRecord[] };
  } catch {
    return;
  }

  for (const decision of parsed.decisions ?? []) {
    const previous = before.get(decision.id);
    if (previous === undefined || previous === decision.status) continue;
    try {
      await store.decisions.updateStatus(decision.id, decision.status, decision.driftReason ?? null);
      log.info({ decisionId: decision.id, from: previous, to: decision.status }, 'decision status synced from the scan');
    } catch (error) {
      log.warn({ err: error, decisionId: decision.id }, 'could not sync decision status');
    }
  }
}
