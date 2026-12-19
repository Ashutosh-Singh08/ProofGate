import { z, type ZodTypeAny } from 'zod';
import { notFound, validationError } from '../errors';
import { decodeCursor, type KeysetCursor } from '../util/cursor';
import { isUuidLike } from '../util/ids';

export function formatIssues(error: z.ZodError): string {
  return error.issues
    .slice(0, 5)
    .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
    .join('; ');
}

export function parseOrThrow<T>(schema: ZodTypeAny, value: unknown, what: string): T {
  const result = schema.safeParse(value);
  if (!result.success) {
    throw validationError(`invalid ${what}: ${formatIssues(result.error)}`);
  }
  return result.data as T;
}

/** Path parameters that address a row by uuid: a malformed id cannot exist. */
export function uuidParam(request: { params: unknown }, key: string): string {
  const params = request.params as Record<string, string | undefined>;
  const value = params[key];
  if (!value || !isUuidLike(value)) {
    throw notFound(`${key} not found`);
  }
  return value;
}

/** Free-form (non-uuid) path parameter, e.g. an engine finding id. */
export function stringParam(request: { params: unknown }, key: string): string {
  const params = request.params as Record<string, string | undefined>;
  const value = params[key];
  if (!value || value.length === 0 || value.length > 512) {
    throw notFound(`${key} not found`);
  }
  return value;
}

export const LimitSchema = z.coerce.number().int().min(1).max(100).default(20);

export interface PageQuery {
  limit: number;
  cursor: KeysetCursor | null;
}
export function pageQuery(query: unknown): PageQuery {
  const parsed = parseOrThrow<{ limit?: number; cursor?: string }>(
    z.object({ limit: LimitSchema, cursor: z.string().optional() }).passthrough(),
    query,
    'query string',
  );

  const cursor = decodeCursor(parsed.cursor);
  if (cursor && !isUuidLike(cursor.id)) {
    throw validationError('cursor is not a valid pagination cursor');
  }
  return { limit: parsed.limit ?? 20, cursor };
}
