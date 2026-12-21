import fs from 'node:fs';
import path from 'node:path';
import { analyze, DecisionStore, defaultDecisionsPath, findFinding, parseExpiry } from '@proofgate/core';
import type { DecisionRecord, DecisionType } from '@proofgate/types';

/**
 * Accept-with-reason.
 *
 * Unlike everything else the console does, this writes into the repository
 * being scanned: `.proofgate/decisions.json`, the same file `proofgate decide`
 * writes. It therefore takes the same arguments, parses them with the same
 * helpers, and goes through the same `DecisionStore`.
 *
 * The repository is scanned again before anything is written, so a decision can
 * only ever describe the code as it is now — never a saved scan, and never code
 * that has changed since the scan on screen.
 */

export const DECISION_TYPES: DecisionType[] = ['suppress', 'false_positive', 'accepted_risk', 'fixed'];

const MAX_RATIONALE = 1_000;
const MAX_NAME = 100;
const MAX_FINDING_ID = 200;

export class DecideError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export interface DecideRequest {
  rootDir: string;
  findingId: string;
  rationale: string;
  decisionType?: string;
  /** `2026-12-31`, `in 90d`, `in 6h` or `never`. */
  expires?: string;
  by?: string;
  /** Test seam: the moment the decision is dated. */
  now?: Date;
}

export interface DecideResult {
  decision: DecisionRecord;
  /** The file that was written. */
  file: string;
  finding: { id: string; title: string; filePath: string; startLine: number };
  warnings: string[];
}

function defaultAuthor(): string {
  return process.env.PROOFGATE_USER || process.env.USERNAME || process.env.USER || 'console';
}

export function recordDecision(request: DecideRequest): DecideResult {
  const rootDir = path.resolve(request.rootDir);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new DecideError(`not a directory: ${rootDir}`, 400);
  }

  const type = (request.decisionType ?? 'accepted_risk') as DecisionType;
  if (!DECISION_TYPES.includes(type)) {
    throw new DecideError(`decision type must be one of: ${DECISION_TYPES.join(', ')}`, 400);
  }

  const findingId = typeof request.findingId === 'string' ? request.findingId.trim() : '';
  if (findingId.length === 0) throw new DecideError('findingId is required', 400);
  if (findingId.length > MAX_FINDING_ID) throw new DecideError('findingId is too long', 400);

  // A suppression without a reason is a future incident.
  const rationale = typeof request.rationale === 'string' ? request.rationale.trim() : '';
  if (rationale.length === 0) throw new DecideError('a reason is required', 400);
  if (rationale.length > MAX_RATIONALE) {
    throw new DecideError(`the reason is longer than ${MAX_RATIONALE} characters`, 400);
  }

  const by = typeof request.by === 'string' ? request.by.trim() : '';
  if (by.length > MAX_NAME) throw new DecideError(`the name is longer than ${MAX_NAME} characters`, 400);

  const now = request.now ?? new Date();
  const expiry = parseExpiry(request.expires, now);
  if (expiry.error) throw new DecideError(expiry.error, 400);

  const scan = analyze({ rootDir, mode: 'full' });
  const { finding, ambiguous } = findFinding(scan.findings, findingId);
  if (!finding) {
    if (ambiguous && ambiguous.length > 1) {
      throw new DecideError(`"${findingId}" matches ${ambiguous.length} findings; use the full id`, 409);
    }
    throw new DecideError(
      `no finding with id "${findingId}" in ${rootDir} — the code may have changed since the scan on screen; scan again`,
      404,
    );
  }

  const file = defaultDecisionsPath(rootDir);
  const store = DecisionStore.open(file);
  const decision = store.add({
    ruleCwe: finding.cwe,
    filePath: finding.filePath,
    symbolName: finding.symbolName,
    astHash: finding.astHash,
    decisionType: type,
    rationale,
    decidedBy: by || defaultAuthor(),
    expiresAt: expiry.at,
    createdAt: now.toISOString(),
  });

  if (!store.save()) {
    throw new DecideError(`could not write ${file}${store.warnings.length > 0 ? `: ${store.warnings.join('; ')}` : ''}`, 500);
  }

  return {
    decision,
    file,
    finding: { id: finding.id, title: finding.title, filePath: finding.filePath, startLine: finding.startLine },
    warnings: [...new Set(store.warnings)],
  };
}
