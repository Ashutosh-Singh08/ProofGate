/**
 * Hand-rolled validators for the committed demo fixtures.
 *
 * The workspace has no runtime schema library available to this package (zod
 * lives behind `@proofgate/types`, which is consumed type-only here), so the
 * checks below are deliberately small and explicit: they assert exactly the
 * fields the pages read, and they are exercised by `test/fixtures.test.ts`.
 *
 * Every validator returns a list of problems; an empty list means "ok".
 */

export interface ValidationIssue {
  path: string;
  message: string;
}

const SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const GATE_ACTIONS = new Set(['BLOCK', 'WARN', 'PASS']);
const GATE_STATUSES = new Set(['BLOCK', 'WARN', 'PASS', 'ERROR']);
const FINDING_STATUSES = new Set([
  'newly_introduced',
  'pre_existing_relevant',
  'pre_existing_unrelated',
  'needs_human_review',
]);
const ATTACK_KINDS = new Set(['source', 'route', 'guard', 'call', 'sanitizer', 'sink']);
const DIRECTIONS = new Set(['seed', 'up', 'down']);
const DECISION_TYPES = new Set(['suppress', 'false_positive', 'accepted_risk', 'fixed']);
const DRIFT_STATUSES = new Set(['active', 'suspended_drift', 'expired', 'revoked']);
const VERIFICATION_STATUSES = new Set([
  'VERIFIED',
  'TYPE_AND_RESCAN_VERIFIED',
  'REJECTED',
  'FAILED_TO_REPRODUCE',
  'SKIPPED',
  'ERROR',
]);
const JOB_STATUSES = new Set([...VERIFICATION_STATUSES, 'queued', 'running', 'failed']);
const VERIFICATION_STEPS = new Set([
  'prepare',
  'exploit-before',
  'apply-patch',
  'typecheck',
  'tests',
  'exploit-after',
  'rescan',
  'cleanup',
]);
const TRIGGERS = new Set(['pull_request', 'manual', 'installation']);
const ROLES = new Set(['viewer', 'reviewer', 'admin']);

type Obj = Record<string, unknown>;

function isObject(value: unknown): value is Obj {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

class Checker {
  readonly issues: ValidationIssue[] = [];

  constructor(private readonly path: string) {}

  fail(message: string): void {
    this.issues.push({ path: this.path, message });
  }

  obj(value: unknown): Obj | null {
    if (!isObject(value)) {
      this.fail('expected an object');
      return null;
    }
    return value;
  }

  array(value: unknown, item: (item: unknown, path: string) => ValidationIssue[], name = 'item'): void {
    if (!Array.isArray(value)) {
      this.fail('expected an array');
      return;
    }
    value.forEach((entry, index) => {
      this.issues.push(...item(entry, `${this.path}.${name}[${index}]`));
    });
  }

  string(source: Obj, key: string, options: { optional?: boolean; nonEmpty?: boolean } = {}): string {
    const { optional = false, nonEmpty = true } = options;
    const value = source[key];
    if (typeof value !== 'string') {
      if (!optional) this.fail(`${key} must be a string`);
      return '';
    }
    if (nonEmpty && value.length === 0) this.fail(`${key} must not be empty`);
    return value;
  }

  number(
    source: Obj,
    key: string,
    options: { optional?: boolean; integer?: boolean; min?: number } = {},
  ): number {
    const { optional = false, integer = false, min } = options;
    const value = source[key];
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      if (!optional) this.fail(`${key} must be a number`);
      return 0;
    }
    if (integer && !Number.isInteger(value)) this.fail(`${key} must be an integer`);
    if (min !== undefined && value < min) this.fail(`${key} must be >= ${min}`);
    return value;
  }

  boolean(source: Obj, key: string, options: { optional?: boolean } = {}): boolean {
    const { optional = false } = options;
    const value = source[key];
    if (typeof value !== 'boolean') {
      if (!optional) this.fail(`${key} must be a boolean`);
      return false;
    }
    return value;
  }

  oneOf(
    source: Obj,
    key: string,
    allowed: Set<string>,
    options: { optional?: boolean } = {},
  ): string {
    const { optional = false } = options;
    const value = source[key];
    if (typeof value !== 'string' || !allowed.has(value)) {
      if (!optional) this.fail(`${key} must be one of ${[...allowed].join('|')}`);
      return '';
    }
    return value;
  }

  isoDate(source: Obj, key: string, options: { nullable?: boolean } = {}): string {
    const { nullable = false } = options;
    const value = source[key];
    if (value === null && nullable) return '';
    if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) {
      this.fail(`${key} must be an ISO timestamp`);
      return '';
    }
    return value;
  }
}

/* -------------------------------------------------------------- contracts */

export function validateAttackPathStep(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.number(o, 'step', { integer: true, min: 1 });
  c.oneOf(o, 'kind', ATTACK_KINDS);
  c.string(o, 'label');
  c.string(o, 'detail');
  c.string(o, 'filePath');
  c.number(o, 'line', { integer: true, min: 0 });
  c.string(o, 'symbol', { optional: true });
  return c.issues;
}

export function validateContextItem(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.string(o, 'filePath');
  c.string(o, 'reason');
  c.number(o, 'distance', { integer: true, min: 0 });
  c.oneOf(o, 'direction', DIRECTIONS);
  return c.issues;
}

export function validateFinding(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.string(o, 'id');
  c.string(o, 'ruleId');
  c.string(o, 'cwe');
  c.string(o, 'title');
  c.oneOf(o, 'severity', SEVERITIES);
  c.number(o, 'cvssScore', { min: 0 });
  c.string(o, 'cvssVector');
  c.oneOf(o, 'status', FINDING_STATUSES);
  c.string(o, 'filePath');
  c.number(o, 'startLine', { integer: true, min: 1 });
  c.number(o, 'endLine', { integer: true, min: 1 });
  c.string(o, 'symbolName', { nonEmpty: false });
  c.string(o, 'astHash', { nonEmpty: false });
  c.array(o.attackPath, validateAttackPathStep, 'attackPath');
  if (!Array.isArray(o.evidence) || o.evidence.some((item) => typeof item !== 'string')) {
    c.fail('evidence must be an array of strings');
  }
  c.array(o.contextTrace, validateContextItem, 'contextTrace');
  c.oneOf(o, 'gateAction', GATE_ACTIONS);
  c.string(o, 'remediation', { nonEmpty: false });
  if (o.verificationStatus !== undefined && o.verificationStatus !== null) {
    c.oneOf(o, 'verificationStatus', VERIFICATION_STATUSES);
  }
  if (o.patchDiff !== undefined && o.patchDiff !== null && typeof o.patchDiff !== 'string') {
    c.fail('patchDiff must be a string or null');
  }
  return c.issues;
}

export function validateScanSummary(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.string(o, 'id');
  c.string(o, 'repoId');
  if (o.prNumber !== null) c.number(o, 'prNumber', { integer: true, min: 1 });
  c.string(o, 'commitSha');
  c.oneOf(o, 'triggerType', TRIGGERS);
  c.oneOf(o, 'gateStatus', GATE_STATUSES);
  c.number(o, 'durationMs', { min: 0 });
  c.number(o, 'filesRead', { integer: true, min: 0 });
  c.number(o, 'countBlock', { integer: true, min: 0 });
  c.number(o, 'countWarn', { integer: true, min: 0 });
  c.isoDate(o, 'createdAt');
  return c.issues;
}

export function validateRepoSummary(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.string(o, 'id');
  c.string(o, 'fullName');
  c.oneOf(o, 'role', ROLES);
  if (o.lastScanAt !== null) c.isoDate(o, 'lastScanAt');
  if (o.lastGateStatus !== null) c.oneOf(o, 'lastGateStatus', GATE_STATUSES);
  return c.issues;
}

export function validateDecisionRecord(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  if (o.schemaVersion !== 1) c.fail('schemaVersion must be 1');
  c.string(o, 'id');
  c.string(o, 'ruleCwe');
  c.string(o, 'filePath');
  c.string(o, 'symbolName', { nonEmpty: false });
  c.string(o, 'astHash', { nonEmpty: false });
  c.oneOf(o, 'decisionType', DECISION_TYPES);
  c.string(o, 'rationale', { nonEmpty: false });
  c.string(o, 'decidedBy', { nonEmpty: false });
  c.isoDate(o, 'createdAt');
  c.isoDate(o, 'expiresAt', { nullable: true });
  c.oneOf(o, 'status', DRIFT_STATUSES);
  c.string(o, 'driftReason', { optional: true });
  return c.issues;
}

export function validateVerificationStepLog(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.oneOf(o, 'step', VERIFICATION_STEPS);
  c.boolean(o, 'ok');
  c.string(o, 'output', { nonEmpty: false });
  c.number(o, 'durationMs', { min: 0 });
  return c.issues;
}

export function validateVerificationJob(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.string(o, 'jobId');
  c.string(o, 'scanId');
  c.string(o, 'findingId');
  c.oneOf(o, 'status', JOB_STATUSES);
  c.number(o, 'attempts', { integer: true, min: 0 });
  c.string(o, 'summary', { nonEmpty: false });
  c.string(o, 'patchDiff', { optional: true, nonEmpty: false });
  c.string(o, 'exploitTest', { optional: true, nonEmpty: false });
  c.array(o.logs, validateVerificationStepLog, 'logs');
  return c.issues;
}

export function validateTrends(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  if (!Array.isArray(o.scansPerDay)) c.fail('scansPerDay must be an array');
  else {
    o.scansPerDay.forEach((point, index) => {
      const p = new Checker(`${path}.scansPerDay[${index}]`);
      const po = p.obj(point);
      if (!po) {
        c.issues.push(...p.issues);
        return;
      }
      const day = p.string(po, 'day');
      if (day && !/^\d{4}-\d{2}-\d{2}$/.test(day)) p.fail('day must be YYYY-MM-DD');
      p.number(po, 'block', { integer: true, min: 0 });
      p.number(po, 'warn', { integer: true, min: 0 });
      p.number(po, 'pass', { integer: true, min: 0 });
      c.issues.push(...p.issues);
    });
  }
  const latency = c.obj(o.latency);
  if (!latency) {
    c.fail('latency must be an object');
  } else {
    const l = new Checker(`${path}.latency`);
    l.number(latency, 'p50', { min: 0 });
    l.number(latency, 'p95', { min: 0 });
    l.number(latency, 'count', { integer: true, min: 0 });
    c.issues.push(...l.issues);
  }
  if (!Array.isArray(o.cweDistribution)) c.fail('cweDistribution must be an array');
  else {
    o.cweDistribution.forEach((entry, index) => {
      const e = new Checker(`${path}.cweDistribution[${index}]`);
      const eo = e.obj(entry);
      if (!eo) {
        c.issues.push(...e.issues);
        return;
      }
      e.string(eo, 'cwe');
      e.number(eo, 'count', { integer: true, min: 0 });
      c.issues.push(...e.issues);
    });
  }
  const verification = c.obj(o.verification);
  if (!verification) {
    c.fail('verification must be an object');
  } else {
    const v = new Checker(`${path}.verification`);
    v.number(verification, 'verified', { integer: true, min: 0 });
    v.number(verification, 'typeAndRescan', { integer: true, min: 0 });
    v.number(verification, 'rejected', { integer: true, min: 0 });
    v.number(verification, 'failedToReproduce', { integer: true, min: 0 });
    v.number(verification, 'passRate', { min: 0 });
    c.issues.push(...v.issues);
  }
  return c.issues;
}

export interface BenchmarkCard {
  id: string;
  title: string;
  value: string;
  detail: string;
  source: string;
  measured: boolean;
}

export function validateBenchmarkCard(value: unknown, path: string): ValidationIssue[] {
  const c = new Checker(path);
  const o = c.obj(value);
  if (!o) return c.issues;
  c.string(o, 'id');
  c.string(o, 'title');
  c.string(o, 'value');
  c.string(o, 'detail', { nonEmpty: false });
  c.string(o, 'source');
  c.boolean(o, 'measured');
  if (o.measured === false && o.value !== 'not measured') {
    c.fail('an unmeasured card must show the value "not measured"');
  }
  if (o.measured === true && o.value === 'not measured') {
    c.fail('a measured card cannot show "not measured"');
  }
  return c.issues;
}
