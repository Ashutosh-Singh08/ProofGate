import type {
  DecisionRecord,
  DecisionType,
  DriftStatus,
  Finding,
  GateStatus,
  OutboxEventType,
  OutboxStatus,
  ProofGateConfig,
  ScanMode,
  VerificationStatus,
  VerificationStepLog,
} from '@proofgate/types';
import type { KeysetCursor } from '../util/cursor';

/**
 * Storage contracts.
 *
 * Every route and worker talks to these interfaces, never to `pg` directly.
 * `src/stores/postgres.ts` implements them with SQL (`src/queries/*`) and
 * `src/stores/memory.ts` implements them in-process for tests.
 */

export type Role = 'admin' | 'reviewer' | 'viewer';
export const ROLES: readonly Role[] = ['admin', 'reviewer', 'viewer'];

export type ScanTrigger = 'pull_request' | 'manual' | 'installation';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'superseded';
export type VerificationJobStatus = VerificationStatus | 'queued' | 'running' | 'failed';

export interface UserRecord {
  id: string;
  githubId: number;
  username: string;
  avatarUrl: string | null;
  createdAt: string;
}

export interface RepoRecord {
  id: string;
  githubRepoId: number;
  fullName: string;
  defaultBranch: string | null;
  isPrivate: boolean;
  installationId: number | null;
  config: ProofGateConfig;
  createdAt: string;
  updatedAt: string;
}

export interface RepoListItem {
  id: string;
  fullName: string;
  role: Role;
  lastScanAt: string | null;
  lastGateStatus: GateStatus | null;
  createdAt: string;
}

export interface ScanRecord {
  id: string;
  repoId: string;
  prNumber: number | null;
  commitSha: string;
  baseSha: string | null;
  headRef: string | null;
  baseRef: string | null;
  triggerType: ScanTrigger;
  status: ScanStatus;
  gateStatus: GateStatus;
  gateReason: string | null;
  mode: ScanMode | null;
  durationMs: number | null;
  filesTotal: number | null;
  filesRead: number | null;
  routesScanned: number | null;
  countBlock: number;
  countWarn: number;
  countPass: number;
  warnings: string[];
  createdAt: string;
  completedAt: string | null;
}

export interface CreateScanInput {
  id?: string;
  repoId: string;
  prNumber?: number | null;
  commitSha: string;
  baseSha?: string | null;
  headRef?: string | null;
  baseRef?: string | null;
  triggerType: ScanTrigger;
  /** Overridable for tests that need a specific partition. */
  createdAt?: string;
}

export interface CompleteScanInput {
  gateStatus: GateStatus;
  gateReason: string;
  mode: ScanMode;
  durationMs: number;
  filesTotal: number;
  filesRead: number;
  routesScanned: number;
  countBlock: number;
  countWarn: number;
  countPass: number;
  warnings: string[];
}

export interface FindingRecord extends Finding {
  scanId: string;
  repoId: string;
  verificationStatus: VerificationStatus | null;
  patchDiff: string | null;
  createdAt: string;
}

export interface DecisionRow extends DecisionRecord {
  repoId: string;
}

export interface NewDecisionInput {
  ruleCwe: string;
  filePath: string;
  symbolName: string;
  astHash: string;
  decisionType: DecisionType;
  rationale: string;
  expiresAt: string | null;
}

export interface OutboxRecord {
  id: number;
  aggregateId: string;
  eventType: OutboxEventType;
  payload: unknown;
  status: OutboxStatus;
  attempts: number;
  nextRetryAt: string;
  lastError: string | null;
  createdAt: string;
}

export interface VerificationRecord {
  jobId: string;
  scanId: string;
  findingId: string;
  repoId: string;
  status: VerificationJobStatus;
  attempts: number;
  summary: string | null;
  patchDiff: string | null;
  exploitTest: string | null;
  logs: VerificationStepLog[];
  createdAt: string;
  updatedAt: string;
}

export interface ScanPageQuery {
  /** Restrict to one repository; `null` lists every repository the user can read. */
  repoId: string | null;
  userId: string;
  limit: number;
  cursor: KeysetCursor | null;
}

export interface TrendDay {
  day: string;
  block: number;
  warn: number;
  pass: number;
}

export interface TrendDTO {
  scansPerDay: TrendDay[];
  latency: { p50: number; p95: number; count: number };
  cweDistribution: Array<{ cwe: string; count: number }>;
  verification: {
    verified: number;
    typeAndRescan: number;
    rejected: number;
    failedToReproduce: number;
    passRate: number;
  };
}

export interface UserStore {
  upsertFromGithub(input: { githubId: number; username: string; avatarUrl: string | null }): Promise<UserRecord>;
  findById(id: string): Promise<UserRecord | null>;
}

export interface RepoStore {
  listForUser(
    userId: string,
    page: { limit: number; cursor: KeysetCursor | null },
  ): Promise<{ items: RepoListItem[]; hasMore: boolean }>;
  findById(repoId: string): Promise<RepoRecord | null>;
  findByGithubRepoId(githubRepoId: number): Promise<RepoRecord | null>;
  upsertFromGithub(input: {
    githubRepoId: number;
    fullName: string;
    defaultBranch?: string | null;
    isPrivate?: boolean;
    installationId?: number | null;
  }): Promise<RepoRecord>;
  updateConfig(repoId: string, config: ProofGateConfig): Promise<RepoRecord | null>;
  roleFor(repoId: string, userId: string): Promise<Role | null>;
  setMember(repoId: string, userId: string, role: Role): Promise<void>;
}

export interface ScanStore {
  create(input: CreateScanInput): Promise<ScanRecord>;
  get(scanId: string): Promise<ScanRecord | null>;
  list(page: ScanPageQuery): Promise<{ items: ScanRecord[]; hasMore: boolean }>;
  markRunning(scanId: string): Promise<void>;
  complete(scanId: string, result: CompleteScanInput): Promise<ScanRecord | null>;
  fail(scanId: string, warnings: string[]): Promise<ScanRecord | null>;
  /** Returns `true` when a queued/running scan was actually superseded. */
  markSuperseded(scanId: string): Promise<boolean>;
}

export interface FindingStore {
  insertMany(scanId: string, repoId: string, findings: Finding[], createdAt?: string): Promise<void>;
  listByScan(scanId: string): Promise<FindingRecord[]>;
  get(findingId: string): Promise<FindingRecord | null>;
  setVerification(
    findingId: string,
    patch: { status: VerificationStatus | null; patchDiff: string | null },
  ): Promise<FindingRecord | null>;
}

export interface DecisionStore {
  list(repoId: string, status?: DriftStatus): Promise<DecisionRow[]>;
  create(repoId: string, input: NewDecisionInput, decidedBy: string): Promise<DecisionRow>;
  get(decisionId: string): Promise<DecisionRow | null>;
  updateStatus(decisionId: string, status: DriftStatus, driftReason?: string | null): Promise<DecisionRow | null>;
}

export interface OutboxStore {
  /** Returns the new event id. */
  enqueue(input: { aggregateId: string; eventType: OutboxEventType; payload: unknown }): Promise<number>;
  /**
   * Atomically claim a batch of due events (`SELECT … FOR UPDATE SKIP LOCKED`)
   * and mark them `processing`. Rows left `processing` by a crashed relay for
   * longer than `lockTimeoutMs` are reclaimed.
   */
  claim(limit: number, options?: { lockTimeoutMs?: number }): Promise<OutboxRecord[]>;
  markDone(id: number): Promise<void>;
  markRetry(id: number, input: { error: string; attempts: number; nextRetryAt: string }): Promise<void>;
  markDead(id: number, input: { error: string; attempts: number }): Promise<void>;
  countPending(): Promise<number>;
  get(id: number): Promise<OutboxRecord | null>;
}

export interface VerificationStore {
  create(input: { jobId: string; scanId: string; findingId: string; repoId: string }): Promise<VerificationRecord>;
  get(jobId: string): Promise<VerificationRecord | null>;
  update(
    jobId: string,
    patch: Partial<
      Pick<VerificationRecord, 'status' | 'attempts' | 'summary' | 'patchDiff' | 'exploitTest' | 'logs'>
    >,
  ): Promise<VerificationRecord | null>;
}

export interface TrendStore {
  get(repoId: string, days: number): Promise<TrendDTO>;
}

export interface Store {
  users: UserStore;
  repos: RepoStore;
  scans: ScanStore;
  findings: FindingStore;
  decisions: DecisionStore;
  outbox: OutboxStore;
  verifications: VerificationStore;
  trends: TrendStore;
  close(): Promise<void>;
}
