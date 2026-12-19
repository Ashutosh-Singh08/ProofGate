import ts from 'typescript';
import type { CallInfo } from './call-info';
import type { Env } from '../indexers/env';

export interface SanitizerMatch {
  name: string;
  reason: string;
}

const NUMERIC_COERCIONS = new Set(['Number', 'parseInt', 'parseFloat', 'BigInt']);

const PARSE_METHODS = new Set(['parse', 'safeParse', 'parseAsync', 'safeParseAsync']);

const GENERIC_SANITIZERS = new Set([
  'escape',
  'escapeHtml',
  'escapeHTML',
  'sanitize',
  'sanitizeHtml',
  'sanitizeInput',
  'sanitizeString',
  'purify',
  'xss',
  'encodeURIComponent',
  'escapeStringRegexp',
]);

const OBJECT_ID_SANITIZERS = new Set(['ObjectId', 'toObjectId', 'isValidObjectId']);

const BOOLEAN_PRODUCING = new Set([
  'includes',
  'startsWith',
  'endsWith',
  'match',
  'test',
  'has',
  'hasOwnProperty',
  'isInteger',
  'isNaN',
  'isArray',
  'every',
  'some',
  'isValid',
  'equals',
]);

function receiverLooksLikeSchema(info: CallInfo): boolean {
  const receiver = info.receiver ?? '';
  if (/zod|schema|validator|parser|dto|env|config|model|form|input/i.test(receiver)) return true;
  if (info.module === 'zod') return true;
  return false;
}

/**
 * Does this call cancel taint?
 *
 * Mirrors the PRD list: `Number()`, `parseInt()`, `zod.parse()`,
 * `validator.*`, parameterised SQL (handled by the sink classifier),
 * `path.resolve(base, x).startsWith(path.resolve(base))` (handled by the CFG
 * guard flags) — plus the obvious extras (`path.basename`, `ObjectId()`,
 * `express-mongo-sanitize`).
 */
export function matchSanitizer(env: Env, call: ts.CallExpression, info: CallInfo): SanitizerMatch | null {
  const name = info.name;

  if (NUMERIC_COERCIONS.has(info.full) || NUMERIC_COERCIONS.has(name)) {
    return { name: info.full, reason: `${info.full}() coerces to a number, so injection payloads cannot survive` };
  }

  if (PARSE_METHODS.has(name) && receiverLooksLikeSchema(info)) {
    return { name: info.full, reason: `${info.full}() validates against a schema` };
  }

  if (info.module === 'validator') {
    return { name: info.full, reason: `validator.${name}() validates its input` };
  }

  if (GENERIC_SANITIZERS.has(name)) {
    return { name: info.full, reason: `${info.full}() escapes or strips dangerous characters` };
  }

  if (name === 'basename' && (info.module === 'path' || info.module === 'node:path' || info.root === 'path')) {
    return { name: info.full, reason: 'path.basename() removes directory components' };
  }

  if (OBJECT_ID_SANITIZERS.has(name) || info.receiverPath.join('.').endsWith('Types.ObjectId')) {
    return { name: info.full, reason: 'casting to an ObjectId rejects operator objects' };
  }

  if (info.module === 'express-mongo-sanitize' || info.module === 'mongo-sanitize') {
    return { name: info.full, reason: 'mongo-sanitize strips $ and . operators' };
  }

  const configured = env.config.sanitizerCalls;
  if (configured.length > 0) {
    for (const pattern of configured) {
      if (pattern === info.full || pattern === name) {
        return { name: info.full, reason: `configured sanitizer ${pattern}` };
      }
    }
  }

  return null;
}

/** Calls whose result is a boolean, so taint cannot flow through them. */
export function producesBoolean(info: CallInfo): boolean {
  return BOOLEAN_PRODUCING.has(info.name);
}

/** Unary `+x` / `-x` also coerce to numbers. */
export function isNumericUnary(node: ts.PrefixUnaryExpression): boolean {
  return (
    node.operator === ts.SyntaxKind.PlusToken ||
    node.operator === ts.SyntaxKind.MinusToken ||
    node.operator === ts.SyntaxKind.TildeToken
  );
}
