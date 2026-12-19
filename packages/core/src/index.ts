/**
 * @proofgate/core — offline analysis engine.
 *
 * Pipeline: index (TypeScript Compiler API) -> bounded diff context ->
 * bottom-up summaries -> route taint runs -> rules -> gate decision.
 */

export { analyze, analyzeRange, analyzeRepo, analyzeStagedDiff, loadConfig } from './analyze';
export type { LoadedConfig } from './analyze';

export { indexRepository } from './indexers/index-repo';
export type { IndexOptions, IndexResult } from './indexers/index-repo';

export { createProgramContext, fallbackCompilerOptions } from './adapters/ts-program';
export type { ProgramContext, ProgramContextOptions } from './adapters/ts-program';

export { buildCFG } from './analysis/cfg-builder';
export type { CFGBlock, CFGEdge, FunctionCFG } from './analysis/cfg-builder';
export { FunctionAnalyzer } from './analysis/function-analyzer';
export { computeSummaries } from './analysis/summary-engine';
export { getChangedFiles, planContext } from './analysis/context-planner';
export { classifySink } from './analysis/sinks';
export { matchSanitizer } from './analysis/sanitizers';
export { scoreCvss, vectorString, baseScore, severityFromScore } from './analysis/cvss';
export type { CvssMetrics, CvssResult } from './analysis/cvss';

export { tarjanSCC, buildCallGraph } from './indexers/call-graph';
export { recognizeExpress } from './indexers/express-recognizer';
export { recognizeNext } from './indexers/nextjs-recognizer';
export { buildFunctionRegistry } from './indexers/function-registry';
export { createEnv } from './indexers/env';
export type { Env } from './indexers/env';

export { canonicalAst, hashAst, hashFunction } from './memory/ast-normalizer';

export { ALL_RULES } from './analysis/rules';
export { buildRouteRuns, createRuleContext, enabledRules } from './analysis/rules/rule-context';
export type { CoreRule, CoreRuleContext, RouteRun } from './analysis/rules/rule-context';

export type {
  FunctionRef,
  FunctionRunResult,
  SinkHit,
  SourceSpec,
  SummaryEntry,
  TaintValue,
} from './analysis/types';

export const CORE_PACKAGE = '@proofgate/core' as const;
export const CORE_VERSION = '0.1.0' as const;
