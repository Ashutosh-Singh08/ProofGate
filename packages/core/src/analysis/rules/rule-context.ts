import type {
  ContextItem,
  FileIR,
  Finding,
  FunctionNode,
  FunctionSummary,
  ProofGateConfig,
  RepoIR,
  RouteNode,
  Rule,
  RuleContext,
  ScanMode,
  SinkType,
} from '@proofgate/types';
import type { Env } from '../../indexers/env';
import type { FunctionAnalyzer } from '../function-analyzer';
import { sourceSpecsForHandler } from '../route-sources';
import type { FunctionRef, SinkHit } from '../types';

export interface RouteRun {
  route: RouteNode;
  handler: FunctionRef;
  hits: SinkHit[];
  unknownReason?: string;
}

/** Core-side rule context: the frozen contract plus the taint runs. */
export interface CoreRuleContext extends RuleContext {
  env: Env;
  routeRuns: RouteRun[];
  changedSet: Set<string>;
  contextTrace: ContextItem[];
  /** Routes indexed by id. */
  routes: Map<string, RouteNode>;
}

export interface CoreRule extends Rule {
  run(ctx: CoreRuleContext): Finding[];
}

/** Run the taint analyser once per route handler (all rules share the result). */
export function buildRouteRuns(env: Env, analyzer: FunctionAnalyzer, routes: RouteNode[]): RouteRun[] {
  const runs: RouteRun[] = [];

  for (const route of routes) {
    for (const handlerId of route.handlerIds) {
      const handler = env.functions.get(handlerId);
      if (!handler) continue;
      const specs = sourceSpecsForHandler(handler, route.framework);
      const result = analyzer.analyze(handler, specs, null);
      runs.push({
        route,
        handler,
        hits: result.sinkHits,
        unknownReason: result.unknownReason,
      });
    }
  }

  return runs;
}

export interface RuleContextInit {
  env: Env;
  repo: RepoIR;
  mode: ScanMode;
  inContext: Set<string>;
  changedFiles: string[];
  contextTrace: ContextItem[];
  routeRuns: RouteRun[];
}

export function createRuleContext(init: RuleContextInit): CoreRuleContext {
  const { env, repo } = init;
  const routes = new Map<string, RouteNode>();
  for (const fileIR of repo.fileIRs) {
    for (const route of fileIR.routes) routes.set(route.id, route);
  }

  const functionsById = new Map<string, FunctionNode>();
  for (const fn of repo.functions) functionsById.set(fn.id, fn);

  const routesByFunction = new Map<string, RouteNode[]>();
  for (const route of routes.values()) {
    for (const handlerId of route.handlerIds) {
      const list = routesByFunction.get(handlerId) ?? [];
      list.push(route);
      routesByFunction.set(handlerId, list);
    }
  }

  const fileIRMap = new Map<string, FileIR>();
  for (const fileIR of repo.fileIRs) fileIRMap.set(fileIR.filePath, fileIR);

  const context: CoreRuleContext = {
    rootDir: env.rootDir,
    mode: init.mode,
    repo,
    config: env.config,
    inContext: init.inContext,
    changedFiles: init.changedFiles,
    env,
    routeRuns: init.routeRuns,
    changedSet: new Set(init.changedFiles),
    contextTrace: init.contextTrace,
    routes,
    callGraph: repo.callGraph,
    fileIR(filePath: string): FileIR | undefined {
      return fileIRMap.get(filePath);
    },
    functionById(id: string): FunctionNode | undefined {
      return functionsById.get(id);
    },
    routeById(id: string): RouteNode | undefined {
      return routes.get(id);
    },
    routesForFunction(functionId: string): RouteNode[] {
      return routesByFunction.get(functionId) ?? [];
    },
    summaryFor(functionId: string): FunctionSummary | undefined {
      const entry = env.summaries.get(functionId);
      if (!entry) return undefined;
      const paramToSink: Record<number, SinkType[]> = {};
      for (const [key, hits] of Object.entries(entry.paramToSinkHits)) {
        paramToSink[Number(key)] = [...new Set(hits.map((hit) => hit.sinkType))];
      }
      return {
        functionId: entry.functionId,
        paramToSink,
        paramToReturn: entry.paramToReturn,
        unconditionalSink: [...new Set(entry.unconditionalSinkHits.map((hit) => hit.sinkType))],
        returnsTainted: entry.returnsTainted,
        sanitizedParams: entry.sanitizedParams,
        unknownReason: entry.unknownReason,
        iterations: entry.iterations,
        widened: entry.widened,
      };
    },
    note(message: string): void {
      env.note(message);
    },
  };

  return context;
}

export function enabledRules(rules: CoreRule[], config: ProofGateConfig, only?: string[]): CoreRule[] {
  const disabled = new Set(config.disabledRules);
  return rules.filter((rule) => {
    if (disabled.has(rule.id)) return false;
    if (only && only.length > 0 && !only.includes(rule.id)) return false;
    return true;
  });
}
