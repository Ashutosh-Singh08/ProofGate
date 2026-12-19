import type ts from 'typescript';
import type { SinkType, TaintState } from '@proofgate/types';

/* ---------------------------------------------------------------- origin */

export interface ProvenanceStep {
  label: string;
  filePath: string;
  line: number;
}

export interface Origin {
  kind: 'route-param' | 'function-param' | 'dynamic' | 'unknown';
  label: string;
  filePath: string;
  line: number;
  steps: ProvenanceStep[];
}

export interface TaintValue {
  state: TaintState;
  /** True when the value is a container (request object or object/array literal). */
  isContainer: boolean;
  /** `source` = a request container such as `req.body`; `literal` = built in code. */
  containerKind?: 'source' | 'literal';
  /** True when a literal embeds a whole request container inside it. */
  embedsContainer?: boolean;
  origin?: Origin;
}

export const UNTAINTED: TaintValue = { state: 'UNTAINTED', isContainer: false };

/* ------------------------------------------------------------- sink hits */

export interface CallSite {
  functionId: string;
  calleeName: string;
  filePath: string;
  line: number;
  argIndex: number;
}

export interface SinkHit {
  sinkType: SinkType;
  callee: string;
  filePath: string;
  line: number;
  column?: number;
  argIndexes: number[];
  /** The dangerous argument that carried taint. */
  argIndex: number;
  /** Taint state of that argument at the sink. */
  taint: TaintState;
  /** `true` when the dangerous argument is a whole attacker-controlled container. */
  containerArg: boolean;
  /** The argument itself is a request container (`req.query`, `req.body`, …). */
  argIsSourceContainer?: boolean;
  /** The argument is a literal that embeds a whole request container. */
  argContainsContainer?: boolean;
  /** True when the sink was reached inside an auth-guarded region. */
  authGuarded: boolean;
  /** Function containing the sink, when known. */
  sinkFunctionId?: string;
  /** Parameter index in the analysed function, or `null` for unconditional. */
  fromParam: number | null;
  /** Call chain leading to the sink (empty when the sink is local). */
  via: CallSite[];
  origin?: Origin;
  /** Sanitizer / safety explanation when the sink is intrinsically safe. */
  safeReason?: string;
}

/* -------------------------------------------------------------- summaries */

export interface SummaryEntry {
  functionId: string;
  paramToSinkHits: Record<number, SinkHit[]>;
  paramToReturn: Record<number, boolean>;
  unconditionalSinkHits: SinkHit[];
  returnsTainted: boolean;
  sanitizedParams: number[];
  unknownReason?: string;
  iterations: number;
  widened: boolean;
}

export function emptySummary(functionId: string): SummaryEntry {
  return {
    functionId,
    paramToSinkHits: {},
    paramToReturn: {},
    unconditionalSinkHits: [],
    returnsTainted: false,
    sanitizedParams: [],
    iterations: 0,
    widened: false,
  };
}

/** What one run of the function analyser produced. */
export interface FunctionRunResult {
  sinkHits: SinkHit[];
  returnsTainted: boolean;
  /** Taint of each `return` expression, joined. */
  returnTaint: TaintState;
  unknownReason?: string;
  iterations: number;
  widened: boolean;
}

export type SourceSpec =
  | { kind: 'param'; index: number; name: string; container: boolean; label: string }
  | { kind: 'route'; key: string; label: string; container: boolean; paramKind: string };

export interface FunctionRef {
  id: string;
  node: ts.FunctionLikeDeclaration;
  relPath: string;
  name: string;
  startLine: number;
  endLine: number;
  params: string[];
  isExported: boolean;
  isAsync: boolean;
  isServerAction: boolean;
  isRouteHandler: boolean;
}
