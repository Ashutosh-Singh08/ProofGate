import type { QueryResultRow } from 'pg';
import type { ProofGateConfig, GateStatus } from '@proofgate/types';
import type { Queryable } from '../db/pool';
import type { RepoListItem, RepoRecord, Role } from '../stores/types';
import type { KeysetCursor } from '../util/cursor';
import { mapRepo, toIso, type RepoRow } from './mappers';

const REPO_COLUMNS =
  'id, github_repo_id, full_name, default_branch, is_private, installation_id, config, created_at, updated_at';

interface RepoListRow extends QueryResultRow {
  id: string;
  full_name: string;
  role: Role;
  created_at: Date | string;
  last_scan_at: Date | string | null;
  last_gate_status: GateStatus | null;
}

export async function listReposForUser(
  db: Queryable,
  userId: string,
  page: { limit: number; cursor: KeysetCursor | null },
): Promise<{ items: RepoListItem[]; hasMore: boolean }> {
  const result = await db.query<RepoListRow>(
    `SELECT r.id,
            r.full_name,
            m.role,
            r.created_at,
            last_scan.created_at AS last_scan_at,
            last_scan.gate_status AS last_gate_status
       FROM repositories r
       JOIN repo_members m ON m.repo_id = r.id AND m.user_id = $1
       LEFT JOIN LATERAL (
         SELECT s.created_at, s.gate_status
           FROM scans s
          WHERE s.repo_id = r.id AND s.status = 'completed'
          ORDER BY s.created_at DESC, s.id DESC
          LIMIT 1
       ) last_scan ON true
      WHERE ($2::timestamptz IS NULL OR (r.created_at, r.id) < ($2::timestamptz, $3::uuid))
      ORDER BY r.created_at DESC, r.id DESC
      LIMIT $4`,
    [userId, page.cursor?.createdAt ?? null, page.cursor?.id ?? null, page.limit + 1],
  );

  const rows = result.rows;
  const hasMore = rows.length > page.limit;
  const items = rows.slice(0, page.limit).map((row) => ({
    id: row.id,
    fullName: row.full_name,
    role: row.role,
    lastScanAt: row.last_scan_at ? toIso(row.last_scan_at) : null,
    lastGateStatus: row.last_gate_status,
    createdAt: toIso(row.created_at),
  }));

  return { items, hasMore };
}

export async function findRepoById(db: Queryable, repoId: string): Promise<RepoRecord | null> {
  const result = await db.query<RepoRow>(`SELECT ${REPO_COLUMNS} FROM repositories WHERE id = $1`, [repoId]);
  const row = result.rows[0];
  return row ? mapRepo(row) : null;
}

export async function findRepoByGithubId(db: Queryable, githubRepoId: number): Promise<RepoRecord | null> {
  const result = await db.query<RepoRow>(`SELECT ${REPO_COLUMNS} FROM repositories WHERE github_repo_id = $1`, [
    githubRepoId,
  ]);
  const row = result.rows[0];
  return row ? mapRepo(row) : null;
}

export async function upsertRepoFromGithub(
  db: Queryable,
  input: {
    githubRepoId: number;
    fullName: string;
    defaultBranch?: string | null;
    isPrivate?: boolean;
    installationId?: number | null;
  },
): Promise<RepoRecord> {
  const result = await db.query<RepoRow>(
    `INSERT INTO repositories (github_repo_id, full_name, default_branch, is_private, installation_id)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (github_repo_id) DO UPDATE
       SET full_name = EXCLUDED.full_name,
           default_branch = COALESCE(EXCLUDED.default_branch, repositories.default_branch),
           is_private = EXCLUDED.is_private,
           installation_id = COALESCE(EXCLUDED.installation_id, repositories.installation_id),
           updated_at = date_trunc('milliseconds', now())
     RETURNING ${REPO_COLUMNS}`,
    [
      input.githubRepoId,
      input.fullName,
      input.defaultBranch ?? null,
      input.isPrivate ?? false,
      input.installationId ?? null,
    ],
  );
  return mapRepo(result.rows[0]!);
}

export async function updateRepoConfig(
  db: Queryable,
  repoId: string,
  config: ProofGateConfig,
): Promise<RepoRecord | null> {
  const result = await db.query<RepoRow>(
    `UPDATE repositories
        SET config = $2::jsonb,
            updated_at = date_trunc('milliseconds', now())
      WHERE id = $1
      RETURNING ${REPO_COLUMNS}`,
    [repoId, JSON.stringify(config)],
  );
  const row = result.rows[0];
  return row ? mapRepo(row) : null;
}

export async function roleFor(db: Queryable, repoId: string, userId: string): Promise<Role | null> {
  const result = await db.query<{ role: Role }>(
    'SELECT role FROM repo_members WHERE repo_id = $1 AND user_id = $2',
    [repoId, userId],
  );
  return result.rows[0]?.role ?? null;
}

export async function setRepoMember(db: Queryable, repoId: string, userId: string, role: Role): Promise<void> {
  await db.query(
    `INSERT INTO repo_members (repo_id, user_id, role)
     VALUES ($1, $2, $3)
     ON CONFLICT (repo_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
    [repoId, userId, role],
  );
}

/** `true` when the repository exists (used to distinguish 404 from 403). */
export async function repoExists(db: Queryable, repoId: string): Promise<boolean> {
  const result = await db.query<{ exists: boolean }>(
    'SELECT EXISTS (SELECT 1 FROM repositories WHERE id = $1) AS exists',
    [repoId],
  );
  return result.rows[0]?.exists ?? false;
}
