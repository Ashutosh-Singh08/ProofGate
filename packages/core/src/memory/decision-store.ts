import fs from 'node:fs';
import path from 'node:path';
import {
  DecisionStoreFileSchema,
  type DecisionMatch,
  type DecisionRecord,
  type DecisionType,
  type Finding,
} from '@proofgate/types';
import { shortHash } from '../util/hash';

/**
 * AST-hashed decision memory (`.proofgate/decisions.json`).
 *
 * A decision is bound to the *structure* of the code (`astHash`), never to a
 * line number, so reformatting keeps a suppression alive while a real change
 * suspends it: the decision flips to `suspended_drift` and the finding
 * resurfaces for review.
 *
 * The store never throws. A missing file means "no decisions"; a corrupt file
 * means "no decisions + a warning", so an unreadable decision can never hide a
 * vulnerability.
 */

export interface LoadedDecisions {
  file: { schemaVersion: 1; decisions: DecisionRecord[] };
  warnings: string[];
  path: string | null;
}

export interface NewDecision {
  ruleCwe: string;
  filePath: string;
  symbolName: string;
  astHash: string;
  decisionType: DecisionType;
  rationale: string;
  decidedBy: string;
  /** ISO timestamp; `null` = never expires. */
  expiresAt?: string | null;
  createdAt?: string;
}

export function defaultDecisionsPath(rootDir: string): string {
  return path.join(path.resolve(rootDir), '.proofgate', 'decisions.json');
}

function emptyFile(): { schemaVersion: 1; decisions: DecisionRecord[] } {
  return { schemaVersion: 1, decisions: [] };
}

/** Read and validate a decision file. Never throws. */
export function loadDecisions(filePath: string | null | undefined): LoadedDecisions {
  if (!filePath) return { file: emptyFile(), warnings: [], path: null };

  let raw: string;
  try {
    if (!fs.existsSync(filePath)) return { file: emptyFile(), warnings: [], path: filePath };
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    return {
      file: emptyFile(),
      warnings: [`could not read ${filePath}: ${(error as Error).message}; all findings are reported`],
      path: filePath,
    };
  }

  return { ...parseDecisions(raw, filePath), path: filePath };
}

/**
 * Validate raw JSON against the decision schema.
 *
 * Anything invalid yields "no decisions + a warning": a broken decision can
 * never hide a vulnerability.
 */
export function parseDecisions(raw: string, label: string): { file: { schemaVersion: 1; decisions: DecisionRecord[] }; warnings: string[] } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      file: emptyFile(),
      warnings: [`${label} is not valid JSON; ignoring it, all findings are reported`],
    };
  }

  const validated = DecisionStoreFileSchema.safeParse(parsed);
  if (!validated.success) {
    return {
      file: emptyFile(),
      warnings: [
        `${label} does not match the decision schema (${validated.error.issues
          .slice(0, 3)
          .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
          .join('; ')}); ignoring it, all findings are reported`,
      ],
    };
  }

  return { file: validated.data as { schemaVersion: 1; decisions: DecisionRecord[] }, warnings: [] };
}

export class DecisionStore {
  readonly filePath: string | null;
  readonly warnings: string[] = [];
  private decisions: DecisionRecord[];
  private dirty = false;

  private constructor(filePath: string | null, decisions: DecisionRecord[], warnings: string[]) {
    this.filePath = filePath;
    this.decisions = decisions;
    this.warnings.push(...warnings);
  }

  /** Open a store; `null` path yields an in-memory (read-only) store. */
  static open(filePath: string | null | undefined): DecisionStore {
    const loaded = loadDecisions(filePath);
    return new DecisionStore(loaded.path, loaded.file.decisions, loaded.warnings);
  }

  list(): DecisionRecord[] {
    return this.decisions.map((decision) => ({ ...decision }));
  }

  find(id: string): DecisionRecord | undefined {
    const found = this.decisions.find((decision) => decision.id === id);
    return found ? { ...found } : undefined;
  }

  get changed(): boolean {
    return this.dirty;
  }

  /** Record a new decision; throws only on programmer error (empty key fields). */
  add(input: NewDecision): DecisionRecord {
    if (!input.ruleCwe || !input.filePath || !input.astHash) {
      throw new Error('a decision needs ruleCwe, filePath and astHash');
    }
    const createdAt = input.createdAt ?? new Date().toISOString();
    const record: DecisionRecord = {
      schemaVersion: 1,
      id: `dec_${shortHash([input.ruleCwe, input.filePath, input.symbolName, input.astHash, createdAt].join('|'), 12)}`,
      ruleCwe: input.ruleCwe,
      filePath: input.filePath,
      symbolName: input.symbolName,
      astHash: input.astHash,
      decisionType: input.decisionType,
      rationale: input.rationale,
      decidedBy: input.decidedBy,
      createdAt,
      expiresAt: input.expiresAt ?? null,
      status: 'active',
    };
    // A newer decision for the same location supersedes older ones.
    this.decisions = this.decisions.filter(
      (existing) =>
        !(
          existing.ruleCwe === record.ruleCwe &&
          existing.filePath === record.filePath &&
          existing.symbolName === record.symbolName &&
          existing.astHash === record.astHash
        ),
    );
    this.decisions.push(record);
    this.dirty = true;
    return { ...record };
  }

  /** Revoke a decision; the finding resurfaces on the next scan. */
  revoke(id: string, reason = 'revoked'): boolean {
    const target = this.decisions.find((decision) => decision.id === id);
    if (!target) return false;
    target.status = 'revoked';
    target.driftReason = reason;
    this.dirty = true;
    return true;
  }

  /**
   * Merge decision records from another source (a shared file, the server).
   *
   * Records already present are updated — the source of truth wins — and new
   * ids are appended. Returns how many were added and updated.
   */
  importRecords(records: DecisionRecord[]): { added: number; updated: number } {
    let added = 0;
    let updated = 0;

    for (const record of records) {
      const existing = this.decisions.find((decision) => decision.id === record.id);
      if (!existing) {
        this.decisions.push({ ...record });
        added += 1;
        continue;
      }
      if (
        existing.status !== record.status ||
        existing.astHash !== record.astHash ||
        existing.expiresAt !== record.expiresAt ||
        existing.driftReason !== record.driftReason
      ) {
        Object.assign(existing, record);
        updated += 1;
      }
    }

    if (added > 0 || updated > 0) this.dirty = true;
    return { added, updated };
  }

  /**
   * Match a finding against the store.
   *
   * Exact `(ruleCwe, filePath, symbolName, astHash)` => a decision about this
   * very code. Same location with a different `astHash` => the code changed
   * since the decision was made (`drifted: true`).
   */
  match(finding: Finding): DecisionMatch | null {
    const candidates = this.decisions.filter(
      (decision) =>
        decision.ruleCwe === finding.cwe &&
        decision.filePath === finding.filePath &&
        decision.symbolName === finding.symbolName,
    );
    if (candidates.length === 0) return null;

    const exact = candidates.find((decision) => decision.astHash === finding.astHash);
    if (exact) {
      return { decision: { ...exact }, drifted: false, reason: 'ast hash matches the recorded decision' };
    }

    const newest = [...candidates].sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0]!;
    return {
      decision: { ...newest },
      drifted: true,
      reason: `code structure changed since decision ${newest.id} was recorded (astHash ${newest.astHash.slice(0, 12)}… != ${finding.astHash.slice(0, 12)}…)`,
    };
  }

  /** Persist atomically. Returns false and records a warning on failure. */
  save(): boolean {
    if (!this.filePath || !this.dirty) return true;
    const payload = { schemaVersion: 1 as const, decisions: this.decisions };
    const tmp = `${this.filePath}.${process.pid}.tmp`;
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.writeFileSync(tmp, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
      fs.renameSync(tmp, this.filePath);
      this.dirty = false;
      return true;
    } catch (error) {
      this.warnings.push(`could not write ${this.filePath}: ${(error as Error).message}`);
      try {
        fs.rmSync(tmp, { force: true });
      } catch {
        /* ignore */
      }
      return false;
    }
  }

  /** Internal mutation used by `applyDecisions`. */
  private update(id: string, patch: Partial<DecisionRecord>): void {
    const target = this.decisions.find((decision) => decision.id === id);
    if (!target) return;
    Object.assign(target, patch);
    this.dirty = true;
  }

  /** @internal — used by `applyDecisions`; returns the mutated record. */
  patchStatus(id: string, status: DecisionRecord['status'], driftReason?: string): void {
    this.update(id, { status, ...(driftReason === undefined ? {} : { driftReason }) });
  }
}

export interface ApplyDecisionsOptions {
  now?: Date;
  /** Write status flips (drift/expiry) back to disk. Default: true. */
  persist?: boolean;
}

export interface ApplyDecisionsResult {
  findings: Finding[];
  /** Decisions that suppressed a finding. */
  suppressed: DecisionRecord[];
  /** Decisions suspended because the code they described changed. */
  drifted: DecisionRecord[];
  /** Decisions that expired or were revoked, so their finding resurfaced. */
  resurfaced: DecisionRecord[];
  warnings: string[];
}

const SUPPRESSING_TYPES = new Set<DecisionType>(['suppress', 'false_positive', 'accepted_risk']);

/**
 * Apply decision memory to a set of findings.
 *
 * Suppressed findings stay in the report (audit trail) but become `PASS`, so
 * they no longer gate the commit. Anything that cannot be honoured — drift,
 * expiry, revocation, a "fixed" decision whose finding is still there — keeps
 * its original gate action and says why.
 */
export function applyDecisions(
  findings: Finding[],
  store: DecisionStore,
  options: ApplyDecisionsOptions = {},
): ApplyDecisionsResult {
  const now = options.now ?? new Date();
  const suppressed: DecisionRecord[] = [];
  const drifted: DecisionRecord[] = [];
  const resurfaced: DecisionRecord[] = [];

  const out = findings.map((finding) => {
    const match = store.match(finding);
    if (!match) return finding;

    const decision = match.decision;

    if (match.drifted) {
      if (decision.status !== 'suspended_drift' || decision.driftReason !== match.reason) {
        store.patchStatus(decision.id, 'suspended_drift', match.reason);
      }
      if (!drifted.some((entry) => entry.id === decision.id)) drifted.push({ ...decision, status: 'suspended_drift', driftReason: match.reason });
      return {
        ...finding,
        decisionId: decision.id,
        evidence: [...finding.evidence, `decision ${decision.id} is suspended: ${match.reason}`],
      };
    }

    // Exact structural match.
    const expired = decision.expiresAt !== null && new Date(decision.expiresAt).getTime() <= now.getTime();
    if (expired && decision.status !== 'expired') {
      store.patchStatus(decision.id, 'expired', `expired at ${decision.expiresAt}`);
    }

    if (decision.status === 'revoked') {
      if (!resurfaced.some((entry) => entry.id === decision.id)) resurfaced.push(decision);
      return {
        ...finding,
        decisionId: decision.id,
        evidence: [...finding.evidence, `decision ${decision.id} was revoked: ${decision.driftReason ?? 'no reason recorded'}`],
      };
    }

    if (expired || decision.status === 'expired') {
      if (!resurfaced.some((entry) => entry.id === decision.id)) resurfaced.push({ ...decision, status: 'expired' });
      return {
        ...finding,
        decisionId: decision.id,
        evidence: [...finding.evidence, `decision ${decision.id} expired at ${decision.expiresAt}`],
      };
    }

    // The code is byte-for-byte the structure that was reviewed, but the
    // decision was suspended by an earlier drift and the code has come back.
    if (decision.status === 'suspended_drift') {
      store.patchStatus(decision.id, 'active', undefined);
    }

    if (!SUPPRESSING_TYPES.has(decision.decisionType)) {
      // `fixed`: the finding is still produced, so the fix did not hold.
      if (!resurfaced.some((entry) => entry.id === decision.id)) resurfaced.push(decision);
      return {
        ...finding,
        decisionId: decision.id,
        evidence: [...finding.evidence, `decision ${decision.id} says this was fixed, but the finding is still produced`],
      };
    }

    if (!suppressed.some((entry) => entry.id === decision.id)) suppressed.push(decision);
    return {
      ...finding,
      gateAction: 'PASS' as const,
      decisionId: decision.id,
      evidence: [...finding.evidence, `suppressed by decision ${decision.id} (${decision.decisionType}): ${decision.rationale}`],
    };
  });

  if (options.persist !== false && store.changed) store.save();
  const warnings = [...new Set(store.warnings)];

  return { findings: out, suppressed, drifted, resurfaced, warnings };
}
