import type { DriftStatus } from '@proofgate/types';
import type { Queryable } from '../db/pool';
import type { DecisionRow, NewDecisionInput } from '../stores/types';
import { mapDecision, type DecisionDbRow } from './mappers';

const DECISION_COLUMNS = `id, repo_id, rule_cwe, file_path, symbol_name, ast_hash, decision_type,
  rationale, decided_by, status, drift_reason, expires_at, created_at`;

export async function listDecisions(
  db: Queryable,
  repoId: string,
  status?: DriftStatus,
): Promise<DecisionRow[]> {
  const result = await db.query<DecisionDbRow>(
    `SELECT ${DECISION_COLUMNS}
       FROM decisions
      WHERE repo_id = $1 AND ($2::text IS NULL OR status = $2)
      ORDER BY created_at DESC, id DESC`,
    [repoId, status ?? null],
  );
  return result.rows.map(mapDecision);
}

export async function createDecision(
  db: Queryable,
  repoId: string,
  input: NewDecisionInput,
  decidedBy: string,
): Promise<DecisionRow> {
  const result = await db.query<DecisionDbRow>(
    `INSERT INTO decisions (repo_id, rule_cwe, file_path, symbol_name, ast_hash, decision_type, rationale, decided_by, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz)
     RETURNING ${DECISION_COLUMNS}`,
    [
      repoId,
      input.ruleCwe,
      input.filePath,
      input.symbolName,
      input.astHash,
      input.decisionType,
      input.rationale,
      decidedBy,
      input.expiresAt,
    ],
  );
  return mapDecision(result.rows[0]!);
}

export async function getDecision(db: Queryable, decisionId: string): Promise<DecisionRow | null> {
  const result = await db.query<DecisionDbRow>(`SELECT ${DECISION_COLUMNS} FROM decisions WHERE id = $1`, [
    decisionId,
  ]);
  const row = result.rows[0];
  return row ? mapDecision(row) : null;
}

export async function updateDecisionStatus(
  db: Queryable,
  decisionId: string,
  status: DriftStatus,
  driftReason?: string | null,
): Promise<DecisionRow | null> {
  const result = await db.query<DecisionDbRow>(
    `UPDATE decisions
        SET status = $2,
            drift_reason = COALESCE($3, drift_reason),
            updated_at = date_trunc('milliseconds', now())
      WHERE id = $1
      RETURNING ${DECISION_COLUMNS}`,
    [decisionId, status, driftReason ?? null],
  );
  const row = result.rows[0];
  return row ? mapDecision(row) : null;
}
