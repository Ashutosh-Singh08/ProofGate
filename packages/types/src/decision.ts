/**
 * Decision memory contracts.
 *
 * A decision ("this finding is an accepted risk / false positive / already
 * fixed") is bound to the *structure* of the code, not to a line number. If
 * the structure changes, the decision is suspended and the finding resurfaces.
 *
 * FROZEN CONTRACT — milestone 1. Additive changes only.
 */

export type DecisionType = 'suppress' | 'false_positive' | 'accepted_risk' | 'fixed';

export type DriftStatus = 'active' | 'suspended_drift' | 'expired' | 'revoked';

export interface DecisionRecord {
  schemaVersion: 1;
  id: string;
  /** Rule CWE the decision applies to, e.g. `CWE-89`. */
  ruleCwe: string;
  /** Repo-relative POSIX path. */
  filePath: string;
  /** Enclosing route/function name. */
  symbolName: string;
  /** Canonical AST hash of the vulnerable subtree when the decision was made. */
  astHash: string;
  decisionType: DecisionType;
  rationale: string;
  /** Username or `cli` / `pr-bot`. */
  decidedBy: string;
  createdAt: string;
  /** ISO timestamp; `null` = never expires. */
  expiresAt: string | null;
  status: DriftStatus;
  /** Present when `status === 'suspended_drift'`. */
  driftReason?: string;
}

export interface DecisionStoreFile {
  schemaVersion: 1;
  decisions: DecisionRecord[];
}

/** Result of matching one finding against the store. */
export interface DecisionMatch {
  decision: DecisionRecord;
  /** The stored decision no longer matches the current code. */
  drifted: boolean;
  reason: string;
}
