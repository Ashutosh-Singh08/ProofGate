import type { QueryResultRow } from 'pg';
import type {
  AttackPathStep,
  ContextItem,
  DecisionType,
  DriftStatus,
  GateAction,
  GateStatus,
  OutboxEventType,
  OutboxStatus,
  ProofGateConfig,
  ScanMode,
  Severity,
  SinkType,
  VerificationStatus,
  VerificationStepLog,
  FindingStatus,
} from '@proofgate/types';
import type {
  DecisionRow,
  FindingRecord,
  OutboxRecord,
  RepoRecord,
  ScanRecord,
  ScanStatus,
  ScanTrigger,
  UserRecord,
  VerificationJobStatus,
  VerificationRecord,
} from '../stores/types';

/** node-postgres returns `timestamptz` as a `Date` and `int8`/`numeric` as strings. */
export function toIso(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'string') return new Date(value).toISOString();
  if (typeof value === 'number') return new Date(value).toISOString();
  throw new Error(`cannot convert ${String(value)} to an ISO timestamp`);
}

export function toIsoOrNull(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return toIso(value);
}

export function toInt(value: unknown): number {
  if (typeof value === 'number') return value;
  return Number.parseInt(String(value), 10);
}

export function toIntOrNull(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  return toInt(value);
}

export function toFloat(value: unknown): number {
  if (typeof value === 'number') return value;
  return Number.parseFloat(String(value));
}

export function toFloatOrNull(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  return toFloat(value);
}

export function jsonArray<T>(value: unknown): T[] {
  if (Array.isArray(value)) return value as T[];
  if (typeof value === 'string') {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  }
  return [];
}

export interface UserRow extends QueryResultRow {
  id: string;
  github_id: string | number;
  username: string;
  avatar_url: string | null;
  created_at: Date | string;
}

export function mapUser(row: UserRow): UserRecord {
  return {
    id: row.id,
    githubId: toInt(row.github_id),
    username: row.username,
    avatarUrl: row.avatar_url,
    createdAt: toIso(row.created_at),
  };
}

export interface RepoRow extends QueryResultRow {
  id: string;
  github_repo_id: string | number;
  full_name: string;
  default_branch: string | null;
  is_private: boolean;
  installation_id: string | number | null;
  config: unknown;
  created_at: Date | string;
  updated_at: Date | string;
}

export function mapRepo(row: RepoRow): RepoRecord {
  const config = (typeof row.config === 'string' ? JSON.parse(row.config) : row.config) as ProofGateConfig | null;
  return {
    id: row.id,
    githubRepoId: toInt(row.github_repo_id),
    fullName: row.full_name,
    defaultBranch: row.default_branch,
    isPrivate: row.is_private,
    installationId: row.installation_id === null ? null : toInt(row.installation_id),
    config: (config ?? {}) as ProofGateConfig,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

export interface ScanRow extends QueryResultRow {
  id: string;
  repo_id: string;
  pr_number: number | null;
  commit_sha: string;
  base_sha: string | null;
  head_ref: string | null;
  base_ref: string | null;
  trigger_type: ScanTrigger;
  status: ScanStatus;
  gate_status: GateStatus;
  gate_reason: string | null;
  mode: ScanMode | null;
  duration_ms: number | null;
  files_total: number | null;
  files_read: number | null;
  routes_scanned: number | null;
  count_block: number | string;
  count_warn: number | string;
  count_pass: number | string;
  warnings: unknown;
  created_at: Date | string;
  completed_at: Date | string | null;
}

export function mapScan(row: ScanRow): ScanRecord {
  return {
    id: row.id,
    repoId: row.repo_id,
    prNumber: row.pr_number === null ? null : toInt(row.pr_number),
    commitSha: row.commit_sha,
    baseSha: row.base_sha,
    headRef: row.head_ref,
    baseRef: row.base_ref,
    triggerType: row.trigger_type,
    status: row.status,
    gateStatus: row.gate_status,
    gateReason: row.gate_reason,
    mode: row.mode,
    durationMs: toIntOrNull(row.duration_ms),
    filesTotal: toIntOrNull(row.files_total),
    filesRead: toIntOrNull(row.files_read),
    routesScanned: toIntOrNull(row.routes_scanned),
    countBlock: toInt(row.count_block),
    countWarn: toInt(row.count_warn),
    countPass: toInt(row.count_pass),
    warnings: jsonArray<string>(row.warnings),
    createdAt: toIso(row.created_at),
    completedAt: toIsoOrNull(row.completed_at),
  };
}

export interface FindingRow extends QueryResultRow {
  id: string;
  scan_id: string;
  repo_id: string;
  rule_id: string;
  cwe: string;
  title: string;
  severity: Severity;
  cvss_score: string | number;
  cvss_vector: string;
  status: FindingStatus;
  file_path: string;
  start_line: number | string;
  end_line: number | string;
  symbol_name: string;
  ast_hash: string;
  gate_action: GateAction;
  sink_type: SinkType | null;
  route_id: string | null;
  remediation: string;
  decision_id: string | null;
  attack_path_jsonb: unknown;
  evidence_jsonb: unknown;
  context_trace_jsonb: unknown;
  verification_status: VerificationStatus | null;
  patch_diff: string | null;
  created_at: Date | string;
}

export function mapFinding(row: FindingRow): FindingRecord {
  return {
    id: row.id,
    ruleId: row.rule_id,
    cwe: row.cwe,
    title: row.title,
    severity: row.severity,
    cvssScore: toFloat(row.cvss_score),
    cvssVector: row.cvss_vector,
    status: row.status,
    filePath: row.file_path,
    startLine: toInt(row.start_line),
    endLine: toInt(row.end_line),
    symbolName: row.symbol_name,
    astHash: row.ast_hash,
    attackPath: jsonArray<AttackPathStep>(row.attack_path_jsonb),
    evidence: jsonArray<string>(row.evidence_jsonb),
    contextTrace: jsonArray<ContextItem>(row.context_trace_jsonb),
    gateAction: row.gate_action,
    ...(row.sink_type ? { sinkType: row.sink_type } : {}),
    ...(row.route_id ? { routeId: row.route_id } : {}),
    remediation: row.remediation,
    ...(row.decision_id ? { decisionId: row.decision_id } : {}),
    scanId: row.scan_id,
    repoId: row.repo_id,
    verificationStatus: row.verification_status,
    patchDiff: row.patch_diff,
    createdAt: toIso(row.created_at),
  };
}

export interface DecisionDbRow extends QueryResultRow {
  id: string;
  repo_id: string;
  rule_cwe: string;
  file_path: string;
  symbol_name: string;
  ast_hash: string;
  decision_type: DecisionType;
  rationale: string;
  decided_by: string;
  status: DriftStatus;
  drift_reason: string | null;
  expires_at: Date | string | null;
  created_at: Date | string;
}

export function mapDecision(row: DecisionDbRow): DecisionRow {
  return {
    schemaVersion: 1,
    id: row.id,
    repoId: row.repo_id,
    ruleCwe: row.rule_cwe,
    filePath: row.file_path,
    symbolName: row.symbol_name,
    astHash: row.ast_hash,
    decisionType: row.decision_type,
    rationale: row.rationale,
    decidedBy: row.decided_by,
    createdAt: toIso(row.created_at),
    expiresAt: toIsoOrNull(row.expires_at),
    status: row.status,
    ...(row.drift_reason ? { driftReason: row.drift_reason } : {}),
  };
}

export interface OutboxDbRow extends QueryResultRow {
  id: string | number;
  aggregate_id: string;
  event_type: OutboxEventType;
  payload: unknown;
  status: OutboxStatus;
  attempts: number | string;
  next_retry_at: Date | string;
  last_error: string | null;
  created_at: Date | string;
}

export function mapOutbox(row: OutboxDbRow): OutboxRecord {
  const payload = typeof row.payload === 'string' ? (JSON.parse(row.payload) as unknown) : row.payload;
  return {
    id: toInt(row.id),
    aggregateId: row.aggregate_id,
    eventType: row.event_type,
    payload,
    status: row.status,
    attempts: toInt(row.attempts),
    nextRetryAt: toIso(row.next_retry_at),
    lastError: row.last_error,
    createdAt: toIso(row.created_at),
  };
}

export interface VerificationDbRow extends QueryResultRow {
  job_id: string;
  scan_id: string;
  finding_id: string;
  repo_id: string;
  status: VerificationJobStatus;
  attempts: number | string;
  summary: string | null;
  patch_diff: string | null;
  exploit_test: string | null;
  logs: unknown;
  created_at: Date | string;
  updated_at: Date | string;
}

export function mapVerification(row: VerificationDbRow): VerificationRecord {
  return {
    jobId: row.job_id,
    scanId: row.scan_id,
    findingId: row.finding_id,
    repoId: row.repo_id,
    status: row.status,
    attempts: toInt(row.attempts),
    summary: row.summary,
    patchDiff: row.patch_diff,
    exploitTest: row.exploit_test,
    logs: jsonArray<VerificationStepLog>(row.logs),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}
