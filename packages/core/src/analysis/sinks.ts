import ts from 'typescript';
import type { SinkType } from '@proofgate/types';
import type { CallInfo } from './call-info';

export interface SinkMatch {
  type: SinkType;
  callee: string;
  argIndexes: number[];
  safe: boolean;
  safeReason?: string;
}

const SQL_MODULES = new Set([
  'mysql',
  'mysql2',
  'mysql2/promise',
  'pg',
  'pg-promise',
  'postgres',
  'postgresql',
  'sqlite3',
  'better-sqlite3',
  'knex',
  'sequelize',
  'typeorm',
  'mssql',
  'oracledb',
  'slonik',
  '@prisma/client',
  'prisma',
]);

const ORM_MODULES = new Set(['@prisma/client', 'prisma', 'sequelize', 'typeorm', 'knex', 'drizzle-orm']);

const NOSQL_MODULES = new Set(['mongodb', 'mongoose', 'mongojs', '@mikro-orm/mongodb']);

const CMD_MODULES = new Set(['child_process', 'node:child_process']);

const HTTP_MODULES = new Set([
  'axios',
  'node-fetch',
  'got',
  'undici',
  'superagent',
  'needle',
  'ky',
  'http',
  'https',
  'node:http',
  'node:https',
]);

const FS_MODULES = new Set(['fs', 'node:fs', 'fs/promises', 'node:fs/promises', 'fs-extra', 'graceful-fs']);

const VM_MODULES = new Set(['vm', 'node:vm']);

const DB_RECEIVER_RE =
  /(^|\.)(db|pool|client|conn|connection|session|sequelize|knex|prisma|sql|queryRunner|repo|repository|entityManager|em|client_?db)$/i;

const MODEL_RECEIVER_RE = /^[A-Z][A-Za-z0-9_]*$/;

const COLLECTION_RECEIVER_RE = /(collection|collections|coll|models?)$/i;

const SQL_METHODS = new Set([
  'query',
  'execute',
  'raw',
  'exec',
  'prepare',
  'unsafeQuery',
  '$queryRawUnsafe',
  '$executeRawUnsafe',
]);

const SAFE_SQL_METHODS = new Set(['$queryRaw', '$executeRaw']);

const NOSQL_METHODS = new Set([
  'find',
  'findOne',
  'findById',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'findByIdAndUpdate',
  'findByIdAndDelete',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'countDocuments',
  'aggregate',
  'distinct',
  'where',
]);

const CMD_SHELL_METHODS = new Set(['exec', 'execSync']);

const CMD_SPAWN_METHODS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'request', 'fetch']);

const FS_METHODS = new Set([
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createReadStream',
  'createWriteStream',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'readdir',
  'readdirSync',
  'open',
  'openSync',
  'stat',
  'statSync',
  'copyFile',
  'copyFileSync',
  'rename',
  'renameSync',
]);

function isPrismaLike(info: CallInfo): boolean {
  if (info.module && ORM_MODULES.has(info.module)) return true;
  return info.receiverPath.some((segment) => segment === 'prisma');
}

function shellOptionEnabled(args: readonly ts.Expression[]): boolean {
  const last = args[args.length - 1];
  if (!last || !ts.isObjectLiteralExpression(last)) return false;
  return last.properties.some(
    (property) =>
      ts.isPropertyAssignment(property) &&
      ts.isIdentifier(property.name) &&
      property.name.text === 'shell' &&
      property.initializer.kind === ts.SyntaxKind.TrueKeyword,
  );
}

/**
 * Decide whether a call is a security sink, which arguments are dangerous and
 * whether the call is intrinsically safe (parameterised query, shell-less spawn).
 */
export function classifySink(info: CallInfo, args: readonly ts.Expression[]): SinkMatch | null {
  const name = info.name;

  /* ---------------------------------------------------------------- SQL */
  if (SAFE_SQL_METHODS.has(name)) {
    return { type: 'SQL', callee: info.full, argIndexes: [0], safe: true, safeReason: `${info.full} uses a parameterised tagged template` };
  }

  if (SQL_METHODS.has(name)) {
    const dbLike =
      (info.module !== null && SQL_MODULES.has(info.module)) ||
      DB_RECEIVER_RE.test(info.receiver ?? '') ||
      name.startsWith('$');
    if (dbLike) {
      if (isPrismaLike(info) && !name.endsWith('Unsafe')) {
        return { type: 'SQL', callee: info.full, argIndexes: [0], safe: true, safeReason: 'ORM builder escapes parameters' };
      }
      return { type: 'SQL', callee: info.full, argIndexes: [0], safe: false };
    }
  }

  /* -------------------------------------------------------------- NoSQL */
  if (NOSQL_METHODS.has(name) && !isPrismaLike(info)) {
    const receiverLast = info.receiverPath[info.receiverPath.length - 1] ?? '';
    const receiverText = info.receiver ?? '';
    const modelLike =
      (info.module !== null && NOSQL_MODULES.has(info.module)) ||
      MODEL_RECEIVER_RE.test(receiverLast) ||
      COLLECTION_RECEIVER_RE.test(receiverText) ||
      DB_RECEIVER_RE.test(receiverText);
    if (modelLike) {
      return { type: 'NOSQL', callee: info.full, argIndexes: [0], safe: false };
    }
  }

  /* --------------------------------------------------------------- exec */
  if (info.module !== null && CMD_MODULES.has(info.module)) {
    if (CMD_SHELL_METHODS.has(name)) {
      return { type: 'CMD', callee: info.full, argIndexes: [0], safe: false };
    }
    if (CMD_SPAWN_METHODS.has(name)) {
      const shell = shellOptionEnabled(args);
      return {
        type: 'CMD',
        callee: info.full,
        argIndexes: [0],
        safe: !shell,
        safeReason: shell ? undefined : `${name} without shell: true does not interpret metacharacters`,
      };
    }
  }
  if (CMD_SHELL_METHODS.has(name) && info.receiverPath.some((segment) => /child_process|childProcess|cp/i.test(segment))) {
    return { type: 'CMD', callee: info.full, argIndexes: [0], safe: false };
  }

  /* --------------------------------------------------------------- HTTP */
  if (name === 'fetch' && info.path.length === 1) {
    return { type: 'HTTP', callee: info.full, argIndexes: [0], safe: false };
  }
  if (info.module !== null && HTTP_MODULES.has(info.module) && HTTP_METHODS.has(name)) {
    return { type: 'HTTP', callee: info.full, argIndexes: [0], safe: false };
  }
  if (info.root === 'axios' && HTTP_METHODS.has(name)) {
    return { type: 'HTTP', callee: info.full, argIndexes: [0], safe: false };
  }

  /* ----------------------------------------------------------------- FS */
  if (info.module !== null && FS_MODULES.has(info.module) && FS_METHODS.has(name)) {
    return { type: 'FS', callee: info.full, argIndexes: [0], safe: false };
  }
  if ((name === 'sendFile' || name === 'download') && info.root === 'res') {
    return { type: 'FS', callee: info.full, argIndexes: [0], safe: false };
  }

  /* ----------------------------------------------------------- redirect */
  if (name === 'redirect' && (info.root === 'res' || info.module === 'next/navigation')) {
    return { type: 'REDIRECT', callee: info.full, argIndexes: [0], safe: false };
  }

  /* ---------------------------------------------------------------- eval */
  if (name === 'eval' && info.path.length === 1) {
    return { type: 'EVAL', callee: info.full, argIndexes: [0], safe: false };
  }
  if (info.module !== null && VM_MODULES.has(info.module) && /^runIn/.test(name)) {
    return { type: 'EVAL', callee: info.full, argIndexes: [0], safe: false };
  }

  /* --------------------------------------------------------- deserialize */
  if (name === 'unserialize' || name === 'deserialize') {
    return { type: 'DESERIALIZE', callee: info.full, argIndexes: [0], safe: false };
  }

  /* ------------------------------------------------------------ template */
  if (name === 'render' && info.root === 'res') {
    return { type: 'TEMPLATE', callee: info.full, argIndexes: [0], safe: false };
  }

  return null;
}

/** `new Function(body)` / `new Function(a, b, body)` */
export function classifyNewExpression(node: ts.NewExpression): SinkMatch | null {
  if (!ts.isIdentifier(node.expression)) return null;
  if (node.expression.text !== 'Function') return null;
  return { type: 'EVAL', callee: 'new Function', argIndexes: [0], safe: false };
}
