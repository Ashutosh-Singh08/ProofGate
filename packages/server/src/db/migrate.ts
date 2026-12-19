import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Pool } from 'pg';
import { listAssets } from '../util/asset';
import type { Logger } from '../logger';

export interface MigrationResult {
  applied: string[];
  skipped: string[];
}

export interface MigrationOptions {
  /** Directory of `.sql` files; defaults to `src/db/migrations`. */
  dir?: string;
  logger?: Logger;
}

const TRACKING_TABLE = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  filename TEXT PRIMARY KEY,
  checksum TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`;

const MIGRATION_LOCK_KEY = 8_675_309_001;

export function defaultMigrationFiles(): string[] {
  return listAssets(path.join('db', 'migrations'), '.sql');
}

function checksum(sql: string): string {
  return createHash('sha256').update(sql, 'utf8').digest('hex');
}

function migrationFiles(dir: string | undefined): string[] {
  if (!dir) return defaultMigrationFiles();
  return fs
    .readdirSync(dir)
    .filter((entry) => entry.endsWith('.sql'))
    .sort()
    .map((entry) => path.join(dir, entry));
}

/**
 * Apply every pending migration, idempotently.
 *
 * - Files are applied in filename order, each inside its own transaction.
 * - `schema_migrations` records the file name and a checksum; a file that has
 *   already been applied is skipped, so running the runner twice is a no-op.
 * - A session-level advisory lock makes concurrent runners safe.
 */
export async function runMigrations(pool: Pool, options: MigrationOptions = {}): Promise<MigrationResult> {
  const files = migrationFiles(options.dir);
  const result: MigrationResult = { applied: [], skipped: [] };

  const client = await pool.connect();
  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK_KEY]);
    await client.query(TRACKING_TABLE);

    const existing = await client.query<{ filename: string; checksum: string }>(
      'SELECT filename, checksum FROM schema_migrations',
    );
    const applied = new Map(existing.rows.map((row) => [row.filename, row.checksum]));

    for (const file of files) {
      const filename = path.basename(file);
      const sql = fs.readFileSync(file, 'utf8');
      const digest = checksum(sql);

      const previous = applied.get(filename);
      if (previous !== undefined) {
        if (previous !== digest) {
          options.logger?.warn(
            { filename },
            'migration file changed after it was applied; skipping (create a new migration instead)',
          );
        }
        result.skipped.push(filename);
        continue;
      }

      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations (filename, checksum) VALUES ($1, $2)', [filename, digest]);
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK');
        throw new Error(`migration ${filename} failed: ${(error as Error).message}`);
      }

      options.logger?.info({ filename }, 'migration applied');
      result.applied.push(filename);
    }
  } finally {
    try {
      await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_LOCK_KEY]);
    } catch {
      /* the connection is gone; the lock is released with the session */
    }
    client.release();
  }

  return result;
}

/** Names of the migrations already recorded in the database. */
export async function appliedMigrations(pool: Pool): Promise<string[]> {
  const client = await pool.connect();
  try {
    await client.query(TRACKING_TABLE);
    const rows = await client.query<{ filename: string }>('SELECT filename FROM schema_migrations ORDER BY filename');
    return rows.rows.map((row) => row.filename);
  } finally {
    client.release();
  }
}

export interface PartitionResult {
  name: string;
  created: boolean;
  reason?: string;
}

/**
 * Create the monthly partition covering `month` for `parent` (`scans` or
 * `findings`).
 *
 * Returns `created: false` when the partition already exists. If the default
 * partition already holds rows for that month Postgres refuses to attach the
 * new partition; that failure is reported (`reason`) instead of being thrown,
 * because the default partition keeps those rows queryable either way.
 */
export async function ensureMonthlyPartition(
  pool: Pool,
  parent: 'scans' | 'findings',
  month: Date,
  logger?: Logger,
): Promise<PartitionResult> {
  const monthStart = new Date(Date.UTC(month.getUTCFullYear(), month.getUTCMonth(), 1));
  const name = `${parent}_${monthStart.getUTCFullYear()}_${String(monthStart.getUTCMonth() + 1).padStart(2, '0')}`;

  const exists = await pool.query<{ exists: boolean }>('SELECT to_regclass($1) IS NOT NULL AS exists', [name]);
  if (exists.rows[0]?.exists) {
    return { name, created: false, reason: 'already exists' };
  }

  try {
    const created = await pool.query<{ name: string }>(
      'SELECT proofgate_create_monthly_partition($1, $2::date) AS name',
      [parent, monthStart.toISOString().slice(0, 10)],
    );
    return { name: created.rows[0]?.name ?? name, created: true };
  } catch (error) {
    const reason = (error as Error).message;
    logger?.warn({ parent, name, reason }, 'could not create monthly partition');
    return { name, created: false, reason };
  }
}
