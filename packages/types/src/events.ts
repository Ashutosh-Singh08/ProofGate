/**
 * Cloud-plane event contracts (outbox, SSE, GitHub webhooks).
 *
 * Not needed by milestones 1-5 at runtime, but frozen now so milestone 7 never
 * has to change shared types.
 *
 * FROZEN CONTRACT — milestone 1. Additive changes only.
 */

export type OutboxEventType = 'pr_comment' | 'check_run' | 'sarif_upload' | 'decision_sync';

export type OutboxStatus = 'pending' | 'processing' | 'done' | 'dead';

export interface OutboxEvent<P = unknown> {
  /** BIGSERIAL in Postgres; absent before insert. */
  id?: number | string;
  aggregateId: string;
  eventType: OutboxEventType;
  payload: P;
  status: OutboxStatus;
  attempts: number;
  /** ISO timestamp. */
  nextRetryAt: string;
  lastError: string | null;
  createdAt: string;
}

export type SSEPhase = 'queued' | 'scanning' | 'exploit' | 'patch' | 'verify' | 'done' | 'error';

export interface SSEProgressEvent {
  scanId: string;
  findingId?: string;
  phase: SSEPhase;
  /** 0..100 */
  progress: number;
  message: string;
  ts: string;
}

/** Minimal, framework-agnostic view of the GitHub `pull_request` webhook. */
export interface WebhookPayload {
  action: string;
  installation?: { id: number };
  repository: {
    id: number;
    full_name: string;
    default_branch?: string;
    private?: boolean;
  };
  pull_request?: {
    number: number;
    head: { sha: string; ref: string };
    base: { sha: string; ref: string };
    state: string;
  };
  sender?: { id: number; login: string };
}

/** What a PR scan job carries through BullMQ. */
export interface PRScanJob {
  repoId: string;
  repoFullName: string;
  installationId: number;
  prNumber: number;
  commitSha: string;
  baseSha: string;
  headRef: string;
  baseRef: string;
  scanId: string;
}
