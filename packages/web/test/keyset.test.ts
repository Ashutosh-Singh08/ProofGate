import { describe, expect, it } from 'vitest';
import { decodeCursor, encodeCursor, paginateKeyset, sortKeysetDesc } from '../src/lib/keyset';

const items = [
  { id: 'c', createdAt: '2026-05-30T10:00:00.000Z' },
  { id: 'b', createdAt: '2026-05-31T10:00:00.000Z' },
  { id: 'a', createdAt: '2026-05-31T10:00:00.000Z' },
];

describe('keyset pagination', () => {
  it('sorts by created_at DESC then id DESC', () => {
    expect(sortKeysetDesc(items).map((item) => item.id)).toEqual(['b', 'a', 'c']);
  });

  it('round-trips an opaque cursor', () => {
    const encoded = encodeCursor(items[1]);
    expect(decodeCursor(encoded)).toEqual({ id: 'b', createdAt: '2026-05-31T10:00:00.000Z' });
  });

  it('rejects a malformed cursor', () => {
    expect(decodeCursor('')).toBeNull();
    expect(decodeCursor('nonsense')).toBeNull();
    expect(decodeCursor('not-a-date~id')).toBeNull();
    expect(decodeCursor(undefined)).toBeNull();
  });

  it('pages without overlaps or gaps and stops with a null cursor', () => {
    const first = paginateKeyset(items, { limit: 2 });
    expect(first.items.map((item) => item.id)).toEqual(['b', 'a']);
    expect(first.nextCursor).toBeTruthy();

    const second = paginateKeyset(items, { limit: 2, cursor: first.nextCursor });
    expect(second.items.map((item) => item.id)).toEqual(['c']);
    expect(second.nextCursor).toBeNull();
  });

  it('returns the first page for an unparsable cursor instead of an empty page', () => {
    expect(paginateKeyset(items, { limit: 2, cursor: 'garbage' }).items).toHaveLength(2);
  });

  it('clamps the page size', () => {
    expect(paginateKeyset(items, { limit: 0 }).items).toHaveLength(1);
    expect(paginateKeyset(items).items).toHaveLength(3);
  });
});
