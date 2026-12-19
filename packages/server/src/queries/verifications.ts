import type { Queryable } from '../db/pool';
import type { VerificationRecord } from '../stores/types';
import { mapVerification, type VerificationDbRow } from './mappers';

const VERIFICATION_COLUMNS = `job_id, scan_id, finding_id, repo_id, status, attempts, summary,
  patch_diff, exploit_test, logs, created_at, updated_at`;

export async function createVerification(
  db: Queryable,
  input: { jobId: string; scanId: string; findingId: string; repoId: string },
): Promise<VerificationRecord> {
  const result = await db.query<VerificationDbRow>(
    `INSERT INTO verifications (job_id, scan_id, finding_id, repo_id)
     VALUES ($1, $2, $3, $4)
     RETURNING ${VERIFICATION_COLUMNS}`,
    [input.jobId, input.scanId, input.findingId, input.repoId],
  );
  return mapVerification(result.rows[0]!);
}

export async function getVerification(db: Queryable, jobId: string): Promise<VerificationRecord | null> {
  const result = await db.query<VerificationDbRow>(
    `SELECT ${VERIFICATION_COLUMNS} FROM verifications WHERE job_id = $1`,
    [jobId],
  );
  const row = result.rows[0];
  return row ? mapVerification(row) : null;
}

export async function updateVerification(
  db: Queryable,
  jobId: string,
  patch: Partial<Pick<VerificationRecord, 'status' | 'attempts' | 'summary' | 'patchDiff' | 'exploitTest' | 'logs'>>,
): Promise<VerificationRecord | null> {
  const result = await db.query<VerificationDbRow>(
    `UPDATE verifications
        SET status = COALESCE($2, status),
            attempts = COALESCE($3, attempts),
            summary = COALESCE($4, summary),
            patch_diff = COALESCE($5, patch_diff),
            exploit_test = COALESCE($6, exploit_test),
            logs = COALESCE($7::jsonb, logs),
            updated_at = date_trunc('milliseconds', now())
      WHERE job_id = $1
      RETURNING ${VERIFICATION_COLUMNS}`,
    [
      jobId,
      patch.status ?? null,
      patch.attempts ?? null,
      patch.summary ?? null,
      patch.patchDiff ?? null,
      patch.exploitTest ?? null,
      patch.logs === undefined ? null : JSON.stringify(patch.logs),
    ],
  );
  const row = result.rows[0];
  return row ? mapVerification(row) : null;
}
