/**
 * Intermediate Representation shared by every analyser.
 *
 * The point of `FileIR` is to decouple the TypeScript Compiler API from the rest
 * of the system: indexers may use `ts.TypeChecker` freely, but taint analysis,
 * rules, caching and reporters only ever see these plain data shapes.
 *
 * FROZEN CONTRACT — milestone 1. Additive changes only.
 */

/* ------------------------------------------------------------------ taint */

/**
 * Lattice order:  UNTAINTED < SANITIZED < UNKNOWN < TAINTED
 *
 * `UNKNOWN` is deliberate: when analysis cannot decide (dynamic dispatch,
 * widened recursion, reflection) we escalate to a human instead of guessing
 * "safe" or "vulnerable".
 */
export type TaintState = 'UNTAINTED' | 'SANITIZED' | 'UNKNOWN' | 'TAINTED';

export const TAINT_RANK: Readonly<Record<TaintState, number>> = {
  UNTAINTED: 0,
  SANITIZED: 1,
  UNKNOWN: 2,
  TAINTED: 3,
};

export function joinTaint(a: TaintState, b: TaintState): TaintState {
  return TAINT_RANK[a] >= TAINT_RANK[b] ? a : b;
}

export function isTainted(state: TaintState): boolean {
  return state === 'TAINTED';
}

export function needsHuman(state: TaintState): boolean {
  return state === 'UNKNOWN';
}

export interface TaintLattice {
  readonly order: Readonly<Record<TaintState, number>>;
  readonly bottom: TaintState;
  readonly top: TaintState;
  join(a: TaintState, b: TaintState): TaintState;
  /** Widen is used to guarantee termination of fixpoint iteration. */
  widen(state: TaintState): TaintState;
}

export const taintLattice: TaintLattice = {
  order: TAINT_RANK,
  bottom: 'UNTAINTED',
  top: 'TAINTED',
  join: joinTaint,
  widen(state: TaintState): TaintState {
    // Two consecutive different states on the same variable => give up precision.
    return state === 'UNTAINTED' || state === 'SANITIZED' ? 'UNKNOWN' : state;
  },
};

/* --------------------------------------------------------------- location */

export interface SourceLocation {
  /** Always POSIX, relative to the repo root: `src/routes/user.ts` */
  filePath: string;
  line: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
}

/* ------------------------------------------------------------------ sinks */

export type SinkType =
  | 'SQL'
  | 'NOSQL'
  | 'CMD'
  | 'HTTP'
  | 'FS'
  | 'REDIRECT'
  | 'EVAL'
  | 'TEMPLATE'
  | 'DESERIALIZE';

/** Vulnerable operation discovered in a file (a "sink" in taint terms). */
export interface SinkNode {
  /** `${filePath}:${line}:${column}:${callee}` */
  id: string;
  type: SinkType;
  /** Human readable callee, e.g. `db.query`, `exec`, `fs.readFile`. */
  callee: string;
  filePath: string;
  line: number;
  column?: number;
  /** Enclosing function id when known. */
  functionId?: string;
  /** Argument indexes that are dangerous when tainted. */
  argIndexes: number[];
  /** True when the call itself is intrinsically safe (parameterised query, …). */
  safe: boolean;
  safeReason?: string;
}

/* ----------------------------------------------------------------- routes */

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD' | 'OPTIONS' | 'ALL';

export type Framework = 'express' | 'next-app-router' | 'next-server-action';

/** A piece of middleware / inline check that protects a route. */
export interface GuardNode {
  name: string;
  kind: 'middleware' | 'inline-check' | 'wrapper';
  /** Heuristic: does the name look like an authentication/authorisation guard? */
  authLike: boolean;
  filePath: string;
  line: number;
  /** Statement index inside its file — used for middleware-order reasoning. */
  orderIdx: number;
  /** Why ProofGate believes this guard applies to the route. */
  reason: string;
}

export type RouteParamKind =
  | 'params'
  | 'query'
  | 'body'
  | 'headers'
  | 'cookies'
  | 'url'
  | 'form'
  | 'payload';

export interface RouteParam {
  /** e.g. `id` */
  name: string;
  /** e.g. `req.params.id` / `request.nextUrl.searchParams.get('id')` */
  accessPath: string;
  kind: RouteParamKind;
}

export interface RouteNode {
  /** `${filePath}#${method}:${path}` */
  id: string;
  framework: Framework;
  method: HttpMethod | 'ACTION';
  /** Fully resolved path including router mount prefixes: `/api/orders/:id`. */
  path: string;
  /** Path as declared on its own router: `/:id`. */
  routerPath: string;
  /** `app`, `ordersRouter`, `route.ts`, … */
  routerName: string;
  filePath: string;
  startLine: number;
  endLine: number;
  isAsync: boolean;
  /** Statement index inside its file. */
  orderIdx: number;
  handlerNames: string[];
  /** Ids of `FunctionNode`s that handle this route. */
  handlerIds: string[];
  guards: GuardNode[];
  authGuarded: boolean;
  /** Set when the route is deliberately public (config/heuristic). */
  publicReason?: string;
  /** Route-level attacked inputs, filled by the recognizers. */
  declaredParams: RouteParam[];
}

export interface FunctionNode {
  /** `${filePath}#${name}@${startLine}` */
  id: string;
  name: string;
  filePath: string;
  startLine: number;
  endLine: number;
  params: string[];
  isExported: boolean;
  isAsync: boolean;
  isServerAction: boolean;
  isRouteHandler: boolean;
  /** Structural hash, filled by the ast-normalizer. */
  astHash?: string;
}

export interface CallEdge {
  /** caller function id */
  from: string;
  /** callee function id, or `external:<name>` when unresolved */
  to: string;
  resolved: boolean;
  calleeName: string;
  /** Repo-relative POSIX path of the call site. */
  filePath: string;
  callSiteLine: number;
}

export interface CallGraph {
  /** Function ids in `functions`. */
  nodes: string[];
  edges: CallEdge[];
  /** Strongly connected components (Tarjan), each a list of function ids. */
  sccs: string[][];
  /** SCCs in reverse topological order (callees before callers). */
  condensationOrder: string[];
}

export interface ImportEdge {
  /** Module specifier as written: `express`, `./orders.router`. */
  source: string;
  resolvedFilePath: string | null;
  isRelative: boolean;
  specifiers: Array<{ imported: string; local: string }>;
  line: number;
}

/* ------------------------------------------------------- secrets / config */

export interface SecretHit {
  filePath: string;
  line: number;
  column?: number;
  /** `aws-access-key`, `jwt`, `generic-high-entropy`, … */
  kind: string;
  /** Never the raw value: first 4 chars + `…` + length. */
  redacted: string;
  entropy: number;
}

export interface ConfigIssue {
  kind: string;
  filePath: string;
  line: number;
  message: string;
  severityHint: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
}

/* ---------------------------------------------------------------- file IR */

export interface FileIR {
  /** Repo-relative POSIX path. */
  filePath: string;
  /** SHA-256 of the file bytes — content-addressed cache key. */
  contentHash: string;
  routes: RouteNode[];
  serverActions: FunctionNode[];
  functions: FunctionNode[];
  imports: ImportEdge[];
  sinks: SinkNode[];
  secrets: SecretHit[];
  configIssues: ConfigIssue[];
  /** True when the file could not be fully parsed (partial AST recovery). */
  partial?: boolean;
  /** Parse/analysis warnings for this file. */
  warnings: string[];
}

/* --------------------------------------------------------------- repo IR */

export interface RepoIR {
  /** Absolute path of the repository root. */
  rootDir: string;
  /** `tsconfig.json` was found and used. */
  usedTsconfig: boolean;
  fileIRs: FileIR[];
  functions: FunctionNode[];
  callGraph: CallGraph;
  warnings: string[];
}
