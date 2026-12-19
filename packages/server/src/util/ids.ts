import { randomUUID } from 'node:crypto';

export function newId(): string {
  return randomUUID();
}

/** Deterministic-enough ordered id used to sort rows with identical timestamps. */
export function isUuidLike(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}
