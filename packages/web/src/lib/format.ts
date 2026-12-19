/**
 * Presentation helpers: severity ordering, durations, relative time and the
 * human labels for every frozen enum the dashboard renders.
 *
 * Pure functions only — no React, no I/O — so they are unit-testable.
 */

import type {
  AttackPathStepKind,
  DecisionType,
  DriftStatus,
  FindingStatus,
  GateAction,
  GateStatus,
  Severity,
  SSEPhase,
  VerificationStatus,
  VerificationStepLog,
} from '@proofgate/types';

/* --------------------------------------------------------------- severity */

/** Highest first. */
export const SEVERITY_ORDER: readonly Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

/** Numeric weight; identical to `SEVERITY_RANK` in `@proofgate/types`. */
export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export function severityRank(severity: Severity): number {
  return SEVERITY_RANK[severity];
}

/** `CRITICAL` before `HIGH` before `MEDIUM` … (`0` when equal). */
export function compareSeverityDesc(a: Severity, b: Severity): number {
  return SEVERITY_RANK[b] - SEVERITY_RANK[a];
}

export function sortBySeverityDesc<T extends { severity: Severity }>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => compareSeverityDesc(a.severity, b.severity));
}

const GATE_ORDER: Readonly<Record<GateAction, number>> = { BLOCK: 0, WARN: 1, PASS: 2 };

export function compareGateAction(a: GateAction, b: GateAction): number {
  return GATE_ORDER[a] - GATE_ORDER[b];
}

/**
 * Dashboard ordering: BLOCK first, then severity (highest first), then file
 * and line — the same stable key the engine uses.
 */
export function compareForDisplay(
  a: { gateAction: GateAction; severity: Severity; filePath: string; startLine: number },
  b: { gateAction: GateAction; severity: Severity; filePath: string; startLine: number },
): number {
  if (a.gateAction !== b.gateAction) return compareGateAction(a.gateAction, b.gateAction);
  const bySeverity = compareSeverityDesc(a.severity, b.severity);
  if (bySeverity !== 0) return bySeverity;
  if (a.filePath !== b.filePath) return a.filePath < b.filePath ? -1 : 1;
  return a.startLine - b.startLine;
}

export function sortForDisplay<T extends Parameters<typeof compareForDisplay>[0]>(
  items: readonly T[],
): T[] {
  return [...items].sort(compareForDisplay);
}

/* -------------------------------------------------------------- durations */

const NOT_AVAILABLE = '—';

/** `310 ms`, `1.32 s`, `2 m 5 s`, `1 h 4 m`. */
export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return NOT_AVAILABLE;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) {
    const seconds = ms / 1000;
    return `${seconds < 10 ? seconds.toFixed(2) : seconds.toFixed(1)} s`;
  }
  if (ms < 3_600_000) {
    const minutes = Math.floor(ms / 60_000);
    const seconds = Math.round((ms % 60_000) / 1000);
    return seconds > 0 ? `${minutes} m ${seconds} s` : `${minutes} m`;
  }
  const hours = Math.floor(ms / 3_600_000);
  const minutes = Math.round((ms % 3_600_000) / 60_000);
  return minutes > 0 ? `${hours} h ${minutes} m` : `${hours} h`;
}

/* ------------------------------------------------------------------- time */

function toEpoch(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const value = Date.parse(iso);
  return Number.isNaN(value) ? null : value;
}

const RELATIVE_UNITS: ReadonlyArray<{ unit: Intl.RelativeTimeFormatUnit; ms: number }> = [
  { unit: 'day', ms: 86_400_000 },
  { unit: 'hour', ms: 3_600_000 },
  { unit: 'minute', ms: 60_000 },
  { unit: 'second', ms: 1000 },
];

/** `just now`, `3 hours ago`, `in 2 days`; `unknown` for unparsable input. */
export function formatRelativeTime(
  iso: string | null | undefined,
  now: Date | number = Date.now(),
): string {
  const epoch = toEpoch(iso);
  if (epoch === null) return 'unknown';
  const nowMs = now instanceof Date ? now.getTime() : now;
  const delta = epoch - nowMs;
  const absolute = Math.abs(delta);
  if (absolute < 45_000) return 'just now';

  const formatter = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
  for (const { unit, ms } of RELATIVE_UNITS) {
    if (absolute >= ms) {
      const amount = Math.round(delta / ms);
      if (amount === 0) return 'just now';
      return formatter.format(amount, unit);
    }
  }
  return 'just now';
}

/** Absolute UTC timestamp, e.g. `1 Jun 2026, 10:00 UTC`. */
export function formatDateTime(iso: string | null | undefined): string {
  const epoch = toEpoch(iso);
  if (epoch === null) return NOT_AVAILABLE;
  return `${new Intl.DateTimeFormat('en-GB', {
    dateStyle: 'medium',
    timeStyle: 'short',
    timeZone: 'UTC',
  }).format(new Date(epoch))} UTC`;
}

/** `YYYY-MM-DD` in UTC, or `null` when unparsable. */
export function toUtcDay(iso: string | null | undefined): string | null {
  const epoch = toEpoch(iso);
  if (epoch === null) return null;
  return new Date(epoch).toISOString().slice(0, 10);
}

/* ----------------------------------------------------------------- labels */

const SEVERITY_LABELS: Readonly<Record<Severity, string>> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  INFO: 'Info',
};

export function severityLabel(severity: Severity): string {
  return SEVERITY_LABELS[severity];
}

const GATE_ACTION_LABELS: Readonly<Record<GateAction, string>> = {
  BLOCK: 'Blocks merge',
  WARN: 'Warns',
  PASS: 'Passes',
};

export function gateActionLabel(action: GateAction): string {
  return GATE_ACTION_LABELS[action];
}

const GATE_STATUS_LABELS: Readonly<Record<GateStatus, string>> = {
  BLOCK: 'Blocked',
  WARN: 'Warned',
  PASS: 'Passed',
  ERROR: 'Error',
};

export function gateStatusLabel(status: GateStatus): string {
  return GATE_STATUS_LABELS[status];
}

const FINDING_STATUS_LABELS: Readonly<Record<FindingStatus, string>> = {
  newly_introduced: 'Newly introduced',
  pre_existing_relevant: 'Pre-existing, relevant',
  pre_existing_unrelated: 'Pre-existing, unrelated',
  needs_human_review: 'Needs human review',
};

export function findingStatusLabel(status: FindingStatus): string {
  return FINDING_STATUS_LABELS[status];
}

const VERIFICATION_STATUS_LABELS: Readonly<Record<VerificationStatus, string>> = {
  VERIFIED: 'Verified (exploit + tests)',
  TYPE_AND_RESCAN_VERIFIED: 'Typecheck + rescan only (tests could not run)',
  REJECTED: 'Rejected (patch broke build or tests)',
  FAILED_TO_REPRODUCE: 'Exploit did not fail before the patch',
  SKIPPED: 'Skipped (no sandbox or no provider)',
  ERROR: 'Infrastructure error',
};

export function verificationStatusLabel(status: VerificationStatus): string {
  return VERIFICATION_STATUS_LABELS[status];
}

export function verificationJobStatusLabel(status: VerificationStatus | 'queued' | 'running' | 'failed'): string {
  if (status === 'queued') return 'Queued';
  if (status === 'running') return 'Running';
  if (status === 'failed') return 'Failed';
  return verificationStatusLabel(status);
}

const DRIFT_STATUS_LABELS: Readonly<Record<DriftStatus, string>> = {
  active: 'Active',
  suspended_drift: 'Suspended — code drifted',
  expired: 'Expired',
  revoked: 'Revoked',
};

export function driftStatusLabel(status: DriftStatus): string {
  return DRIFT_STATUS_LABELS[status];
}

const DECISION_TYPE_LABELS: Readonly<Record<DecisionType, string>> = {
  suppress: 'Suppress',
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  fixed: 'Already fixed',
};

export function decisionTypeLabel(type: DecisionType): string {
  return DECISION_TYPE_LABELS[type];
}

const PHASE_LABELS: Readonly<Record<SSEPhase, string>> = {
  queued: 'Queued',
  scanning: 'Scanning',
  exploit: 'Exploit test',
  patch: 'Patch',
  verify: 'Verify',
  done: 'Done',
  error: 'Error',
};

export function phaseLabel(phase: SSEPhase): string {
  return PHASE_LABELS[phase];
}

const STEP_LABELS: Readonly<Record<VerificationStepLog['step'], string>> = {
  prepare: 'Prepare sandbox',
  'exploit-before': 'Exploit must FAIL before patch',
  'apply-patch': 'Apply patch',
  typecheck: 'Typecheck',
  tests: 'Repository tests',
  'exploit-after': 'Exploit must PASS after patch',
  rescan: 'Rescan',
  cleanup: 'Cleanup',
};

export function verificationStepLabel(step: VerificationStepLog['step']): string {
  return STEP_LABELS[step];
}

const ATTACK_KIND_LABELS: Readonly<Record<AttackPathStepKind, string>> = {
  route: 'Route',
  source: 'Source',
  guard: 'Guard',
  call: 'Call',
  sanitizer: 'Sanitizer',
  sink: 'Sink',
};

export function attackKindLabel(kind: AttackPathStepKind): string {
  return ATTACK_KIND_LABELS[kind];
}

/* ------------------------------------------------------------------- misc */

export function shortSha(sha: string | null | undefined, length = 7): string {
  if (!sha) return NOT_AVAILABLE;
  return sha.length <= length ? sha : sha.slice(0, length);
}

export function truncate(text: string, max = 120): string {
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

export function formatPercent(fraction: number | null | undefined, digits = 0): string {
  if (fraction === null || fraction === undefined || !Number.isFinite(fraction)) {
    return NOT_AVAILABLE;
  }
  return `${(fraction * 100).toFixed(digits)}%`;
}

export function formatCount(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return NOT_AVAILABLE;
  return new Intl.NumberFormat('en-GB').format(value);
}
