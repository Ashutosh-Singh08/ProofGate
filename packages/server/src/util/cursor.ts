import { validationError } from '../errors';

/**
 * Keyset pagination.
 *
 * Every list endpoint orders by `(created_at DESC, id DESC)`; the cursor is the
 * last row of the previous page, base64url-encoded JSON so it is opaque to the
 * client and stable across inserts.
 */
export interface KeysetCursor {
  createdAt: string;
  id: string;
}

export function encodeCursor(cursor: KeysetCursor): string {
  return Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
}

/** Returns `null` for an absent cursor; throws a `validation` error for a malformed one. */
export function decodeCursor(raw: string | undefined | null): KeysetCursor | null {
  if (raw === undefined || raw === null || raw === '') return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
  } catch {
    throw validationError('cursor is not a valid pagination cursor');
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw validationError('cursor is not a valid pagination cursor');
  }

  const candidate = parsed as { createdAt?: unknown; id?: unknown };
  if (typeof candidate.createdAt !== 'string' || typeof candidate.id !== 'string') {
    throw validationError('cursor is not a valid pagination cursor');
  }
  if (Number.isNaN(Date.parse(candidate.createdAt))) {
    throw validationError('cursor is not a valid pagination cursor');
  }

  return { createdAt: candidate.createdAt, id: candidate.id };
}

/**
 * Compare two rows under the `(created_at DESC, id DESC)` ordering.
 * Negative when `a` sorts before (i.e. is newer than) `b`.
 */
export function compareKeyset(a: KeysetCursor, b: KeysetCursor): number {
  const byDate = Date.parse(b.createdAt) - Date.parse(a.createdAt);
  if (byDate !== 0) return byDate;
  return a.id < b.id ? 1 : a.id > b.id ? -1 : 0;
}
