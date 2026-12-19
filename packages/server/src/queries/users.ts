import type { Queryable } from '../db/pool';
import type { UserRecord } from '../stores/types';
import { mapUser, type UserRow } from './mappers';

const COLUMNS = 'id, github_id, username, avatar_url, created_at';

export async function upsertUser(
  db: Queryable,
  input: { githubId: number; username: string; avatarUrl: string | null },
): Promise<UserRecord> {
  const result = await db.query<UserRow>(
    `INSERT INTO users (github_id, username, avatar_url)
     VALUES ($1, $2, $3)
     ON CONFLICT (github_id) DO UPDATE
       SET username = EXCLUDED.username,
           avatar_url = EXCLUDED.avatar_url,
           updated_at = date_trunc('milliseconds', now())
     RETURNING ${COLUMNS}`,
    [input.githubId, input.username, input.avatarUrl],
  );
  return mapUser(result.rows[0]!);
}

export async function findUserById(db: Queryable, id: string): Promise<UserRecord | null> {
  const result = await db.query<UserRow>(`SELECT ${COLUMNS} FROM users WHERE id = $1`, [id]);
  const row = result.rows[0];
  return row ? mapUser(row) : null;
}
