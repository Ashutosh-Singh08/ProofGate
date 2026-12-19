import type { OutboxEventType } from '@proofgate/types';
import type { Queryable } from '../db/pool';
import type { OutboxRecord } from '../stores/types';
import { mapOutbox, type OutboxDbRow } from './mappers';

const OUTBOX_COLUMNS = 'id, aggregate_id, event_type, payload, status, attempts, next_retry_at, last_error, created_at';

export async function enqueueOutboxEvent(
  db: Queryable,
  input: { aggregateId: string; eventType: OutboxEventType; payload: unknown },
): Promise<number> {
  const result = await db.query<{ id: string }>(
    `INSERT INTO outbox_events (aggregate_id, event_type, payload)
     VALUES ($1, $2, $3::jsonb)
     RETURNING id`,
    [input.aggregateId, input.eventType, JSON.stringify(input.payload ?? {})],
  );
  return Number.parseInt(result.rows[0]!.id, 10);
}

/**
 * Claim due events with `SELECT … FOR UPDATE SKIP LOCKED`.
 *
 * Two relays running at the same time never block each other and never claim
 * the same row: the CTE locks the candidate rows in the same transaction that
 * flips them to `processing`. Rows abandoned by a crashed relay (`processing`
 * for longer than `lockTimeoutMs`) become claimable again.
 */
export async function claimOutboxEvents(
  db: Queryable,
  limit: number,
  options: { lockTimeoutMs?: number } = {},
): Promise<OutboxRecord[]> {
  const lockTimeoutMs = options.lockTimeoutMs ?? 60_000;
  const result = await db.query<OutboxDbRow>(
    `WITH due AS (
       SELECT id
         FROM outbox_events
        WHERE (status = 'pending' AND next_retry_at <= now())
           OR (status = 'processing' AND updated_at <= now() - ($2::bigint * INTERVAL '1 millisecond'))
        ORDER BY next_retry_at ASC, id ASC
        LIMIT $1
        FOR UPDATE SKIP LOCKED
     )
     UPDATE outbox_events o
        SET status = 'processing',
            updated_at = date_trunc('milliseconds', now())
       FROM due
      WHERE o.id = due.id
      RETURNING ${OUTBOX_COLUMNS.split(', ').map((column) => `o.${column}`).join(', ')}`,
    [limit, lockTimeoutMs],
  );
  return result.rows.map(mapOutbox);
}

export async function markOutboxDone(db: Queryable, id: number): Promise<void> {
  await db.query(
    `UPDATE outbox_events
        SET status = 'done', last_error = NULL, updated_at = date_trunc('milliseconds', now())
      WHERE id = $1`,
    [id],
  );
}

export async function markOutboxRetry(
  db: Queryable,
  id: number,
  input: { error: string; attempts: number; nextRetryAt: string },
): Promise<void> {
  await db.query(
    `UPDATE outbox_events
        SET status = 'pending',
            attempts = $2,
            last_error = $3,
            next_retry_at = $4::timestamptz,
            updated_at = date_trunc('milliseconds', now())
      WHERE id = $1`,
    [id, input.attempts, input.error, input.nextRetryAt],
  );
}

export async function markOutboxDead(
  db: Queryable,
  id: number,
  input: { error: string; attempts: number },
): Promise<void> {
  await db.query(
    `UPDATE outbox_events
        SET status = 'dead',
            attempts = $2,
            last_error = $3,
            updated_at = date_trunc('milliseconds', now())
      WHERE id = $1`,
    [id, input.attempts, input.error],
  );
}

export async function countPendingOutbox(db: Queryable): Promise<number> {
  const result = await db.query<{ count: string }>(
    "SELECT count(*)::text AS count FROM outbox_events WHERE status = 'pending'",
  );
  return Number.parseInt(result.rows[0]?.count ?? '0', 10);
}

export async function getOutboxEvent(db: Queryable, id: number): Promise<OutboxRecord | null> {
  const result = await db.query<OutboxDbRow>(`SELECT ${OUTBOX_COLUMNS} FROM outbox_events WHERE id = $1`, [id]);
  const row = result.rows[0];
  return row ? mapOutbox(row) : null;
}
