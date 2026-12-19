/**
 * Keyset pagination helper.
 *
 * The server's cursor is opaque: the dashboard only ever echoes it back. The
 * implementation below is therefore used by the **demo** data source (which has
 * to satisfy the same `limit`/`cursor`/`nextCursor` contract from committed
 * JSON) and by tests — never to decode a real server cursor.
 */

export interface KeysetItem {
  id: string;
  createdAt: string;
}

export interface KeysetPage<T> {
  items: T[];
  nextCursor: string | null;
}

const CURSOR_SEPARATOR = '~';

export function encodeCursor(item: KeysetItem): string {
  return `${encodeURIComponent(item.createdAt)}${CURSOR_SEPARATOR}${encodeURIComponent(item.id)}`;
}

export function decodeCursor(cursor: string | null | undefined): KeysetItem | null {
  if (!cursor) return null;
  const separator = cursor.indexOf(CURSOR_SEPARATOR);
  if (separator <= 0) return null;
  const createdAt = decodeURIComponent(cursor.slice(0, separator));
  const id = decodeURIComponent(cursor.slice(separator + 1));
  if (!createdAt || !id || Number.isNaN(Date.parse(createdAt))) return null;
  return { createdAt, id };
}

function compareDesc(a: KeysetItem, b: KeysetItem): number {
  const ta = Date.parse(a.createdAt);
  const tb = Date.parse(b.createdAt);
  if (ta !== tb) return tb - ta;
  return a.id < b.id ? 1 : a.id > b.id ? -1 : 0;
}

/** `(created_at DESC, id DESC)` — the stable order `docs/API.md` promises. */
export function sortKeysetDesc<T extends KeysetItem>(items: readonly T[]): T[] {
  return [...items].sort(compareDesc);
}

/**
 * Page through `items` with a cursor that points at the last item of the
 * previous page. An unparsable cursor returns the first page (the server
 * behaviour we mimic), never an empty page.
 */
export function paginateKeyset<T extends KeysetItem>(
  items: readonly T[],
  options: { limit?: number; cursor?: string | null } = {},
): KeysetPage<T> {
  const limit = Math.max(1, Math.min(Math.trunc(options.limit ?? 20), 200));
  const ordered = sortKeysetDesc(items);
  const cursor = decodeCursor(options.cursor);
  let start = 0;
  if (cursor) {
    const index = ordered.findIndex(
      (item) => compareDesc({ id: item.id, createdAt: item.createdAt }, cursor) > 0,
    );
    start = index === -1 ? ordered.length : index;
  }
  const page = ordered.slice(start, start + limit);
  const hasMore = start + limit < ordered.length;
  const last = page[page.length - 1];
  return { items: page, nextCursor: hasMore && last ? encodeCursor(last) : null };
}
