import type { Queryable } from '../db/pool';
import type { CompleteScanInput, CreateScanInput, ScanPageQuery, ScanRecord } from '../stores/types';
import { mapScan, type ScanRow } from './mappers';

const SCAN_COLUMNS = `id, repo_id, pr_number, commit_sha, base_sha, head_ref, base_ref, trigger_type, status,
  gate_status, gate_reason, mode, duration_ms, files_total, files_read, routes_scanned,
  count_block, count_warn, count_pass, warnings, created_at, completed_at`;

export async function createScan(db: Queryable, input: CreateScanInput): Promise<ScanRecord> {
  const result = await db.query<ScanRow>(
    `INSERT INTO scans (id, repo_id, pr_number, commit_sha, base_sha, head_ref, base_ref, trigger_type, created_at)
     VALUES (COALESCE($1::uuid, gen_random_uuid()), $2, $3, $4, $5, $6, $7, $8,
             COALESCE($9::timestamptz, date_trunc('milliseconds', now())))
     RETURNING ${SCAN_COLUMNS}`,
    [
      input.id ?? null,
      input.repoId,
      input.prNumber ?? null,
      input.commitSha,
      input.baseSha ?? null,
      input.headRef ?? null,
      input.baseRef ?? null,
      input.triggerType,
      input.createdAt ?? null,
    ],
  );
  return mapScan(result.rows[0]!);
}

export async function getScan(db: Queryable, scanId: string): Promise<ScanRecord | null> {
  const result = await db.query<ScanRow>(`SELECT ${SCAN_COLUMNS} FROM scans WHERE id = $1`, [scanId]);
  const row = result.rows[0];
  return row ? mapScan(row) : null;
}

/**
 * Keyset pagination over `(created_at DESC, id DESC)`.
 *
 * One extra row is fetched to decide whether a next page exists; the cursor of
 * the *last returned* row is what the route hands back to the client.
 */
export async function listScans(
  db: Queryable,
  page: ScanPageQuery,
): Promise<{ items: ScanRecord[]; hasMore: boolean }> {
  const result = await db.query<ScanRow>(
    `SELECT ${SCAN_COLUMNS}
       FROM scans s
      WHERE ($1::uuid IS NULL OR s.repo_id = $1)
        AND EXISTS (SELECT 1 FROM repo_members m WHERE m.repo_id = s.repo_id AND m.user_id = $2)
        AND ($3::timestamptz IS NULL OR (s.created_at, s.id) < ($3::timestamptz, $4::uuid))
      ORDER BY s.created_at DESC, s.id DESC
      LIMIT $5`,
    [page.repoId, page.userId, page.cursor?.createdAt ?? null, page.cursor?.id ?? null, page.limit + 1],
  );

  const rows = result.rows;
  const hasMore = rows.length > page.limit;
  return { items: rows.slice(0, page.limit).map(mapScan), hasMore };
}

export async function markScanRunning(db: Queryable, scanId: string): Promise<void> {
  await db.query(
    `UPDATE scans SET status = 'running' WHERE id = $1 AND status IN ('queued', 'running')`,
    [scanId],
  );
}

export async function completeScan(
  db: Queryable,
  scanId: string,
  result: CompleteScanInput,
): Promise<ScanRecord | null> {
  const rows = await db.query<ScanRow>(
    `UPDATE scans
        SET status = 'completed',
            gate_status = $2,
            gate_reason = $3,
            mode = $4,
            duration_ms = $5,
            files_total = $6,
            files_read = $7,
            routes_scanned = $8,
            count_block = $9,
            count_warn = $10,
            count_pass = $11,
            warnings = $12::jsonb,
            completed_at = date_trunc('milliseconds', now())
      WHERE id = $1
      RETURNING ${SCAN_COLUMNS}`,
    [
      scanId,
      result.gateStatus,
      result.gateReason,
      result.mode,
      result.durationMs,
      result.filesTotal,
      result.filesRead,
      result.routesScanned,
      result.countBlock,
      result.countWarn,
      result.countPass,
      JSON.stringify(result.warnings),
    ],
  );
  const row = rows.rows[0];
  return row ? mapScan(row) : null;
}

export async function failScan(db: Queryable, scanId: string, warnings: string[]): Promise<ScanRecord | null> {
  const rows = await db.query<ScanRow>(
    `UPDATE scans
        SET status = 'failed',
            gate_status = 'ERROR',
            gate_reason = 'scan failed',
            warnings = $2::jsonb,
            completed_at = date_trunc('milliseconds', now())
      WHERE id = $1
      RETURNING ${SCAN_COLUMNS}`,
    [scanId, JSON.stringify(warnings)],
  );
  const row = rows.rows[0];
  return row ? mapScan(row) : null;
}

export async function supersedeScan(db: Queryable, scanId: string): Promise<boolean> {
  const rows = await db.query<{ id: string }>(
    `UPDATE scans
        SET status = 'superseded', completed_at = date_trunc('milliseconds', now())
      WHERE id = $1 AND status IN ('queued', 'running')
      RETURNING id`,
    [scanId],
  );
  return rows.rowCount === 1;
}
