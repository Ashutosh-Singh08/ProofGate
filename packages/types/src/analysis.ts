/**
 * Scan-level contracts: options, results, rule interface and function summaries.
 *
 * FROZEN CONTRACT — milestone 1. Additive changes only.
 */

import type { ContextItem, Finding, GateStatus } from './finding';
import type { ProofGateConfig } from './config';
import type { CallGraph, FileIR, FunctionNode, RepoIR, RouteNode, SinkType } from './ir';

export type ScanMode = 'staged' | 'full' | 'range';

export interface ScanOptions {
  /** Absolute path to the repository root. */
  rootDir: string;
  mode: ScanMode;
  /** For `range` mode: `git diff <baseRef>...<headRef>`. */
  baseRef?: string;
  headRef?: string;
  /** Explicit tsconfig path; `null` = zero-config fallback. */
  tsconfigPath?: string | null;
  /** Directory for the SHA-256 AST cache; `null` disables caching. */
  cacheDir?: string | null;
  /** Path to `.proofgate/decisions.json`; `null` disables decision memory. */
  decisionsPath?: string | null;
  /** Path to `.proofgate/config.json`. */
  configPath?: string | null;
  /** Bounded context caps (override config). */
  maxFiles?: number;
  maxDepth?: number;
  /** Rule ids to run; `undefined` = all enabled rules. */
  onlyRules?: string[];
  /** Emit progress lines through this callback. */
  onProgress?: (line: string) => void;
  /** Wall-clock budget for the whole scan in ms (soft cap). */
  budgetMs?: number;
}

/**
 * Bottom-up summary of one function, computed over its CFG and used to decide
 * taint for callers without re-analysing the callee body.
 */
export interface FunctionSummary {
  functionId: string;
  /** Parameter index -> sink kinds it can reach. */
  paramToSink: Record<number, SinkType[]>;
  /** Parameter index -> whether the return value depends on it. */
  paramToReturn: Record<number, boolean>;
  /** Sinks reached regardless of the arguments. */
  unconditionalSink: SinkType[];
  /** Any parameter tainted => return value tainted. */
  returnsTainted: boolean;
  /** Parameters whose taint is cancelled by an in-body sanitizer. */
  sanitizedParams: number[];
  /** Human-review escalation (dynamic dispatch, unresolvable call). */
  unknownReason?: string;
  /** Fixpoint iterations consumed. */
  iterations: number;
  /** True when iteration was cut off and widened to UNKNOWN. */
  widened: boolean;
}

export interface RuleContext {
  rootDir: string;
  mode: ScanMode;
  repo: RepoIR;
  config: ProofGateConfig;
  /** Files inside the bounded context window. */
  inContext: Set<string>;
  /** Files that changed (staged/range mode); empty for full scans. */
  changedFiles: string[];
  fileIR(filePath: string): FileIR | undefined;
  functionById(id: string): FunctionNode | undefined;
  routeById(id: string): RouteNode | undefined;
  routesForFunction(functionId: string): RouteNode[];
  summaryFor(functionId: string): FunctionSummary | undefined;
  callGraph: CallGraph;
  /** Helper for rules to log why they looked at a file. */
  note(message: string): void;
}

export interface Rule {
  id: string;
  cwe: string;
  title: string;
  description: string;
  run(ctx: RuleContext): Finding[];
}

export interface ScanCounts {
  block: number;
  warn: number;
  pass: number;
}

/** What decision memory did to this scan's findings (milestone 3, additive). */
export interface DecisionSummary {
  /** Findings silenced by an active decision. */
  suppressed: number;
  /** Decisions suspended because the code they described changed. */
  drifted: number;
  /** Decisions that expired, were revoked, or claimed a fix that did not hold. */
  resurfaced: number;
}

export interface ScanResult {
  rootDir: string;
  mode: ScanMode;
  gateStatus: GateStatus;
  durationMs: number;
  filesTotal: number;
  filesRead: number;
  /** Routes inside the context window that were analysed. */
  routesScanned: number;
  /** Files inside the bounded context window. */
  filesConsidered: string[];
  findings: Finding[];
  contextTrace: ContextItem[];
  warnings: string[];
  cacheHits: number;
  cacheMisses: number;
  counts: ScanCounts;
  /** Present when decision memory was consulted. */
  decisionSummary?: DecisionSummary;
  /** Decided by rule severities; present when non-PASS. */
  gateReason: string;
}

export function emptyScanResult(rootDir: string, mode: ScanMode): ScanResult {
  return {
    rootDir,
    mode,
    gateStatus: 'PASS',
    durationMs: 0,
    filesTotal: 0,
    filesRead: 0,
    routesScanned: 0,
    filesConsidered: [],
    findings: [],
    contextTrace: [],
    warnings: [],
    cacheHits: 0,
    cacheMisses: 0,
    counts: { block: 0, warn: 0, pass: 0 },
    gateReason: 'no findings',
  };
}
