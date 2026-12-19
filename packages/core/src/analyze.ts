import fs from 'node:fs';
import path from 'node:path';
import {
  compareFindings,
  parseConfig,
  type Finding,
  type GateStatus,
  type ProofGateConfig,
  type ScanOptions,
  type ScanResult,
} from '@proofgate/types';
import { getChangedFiles, planContext } from './analysis/context-planner';
import { FunctionAnalyzer } from './analysis/function-analyzer';
import { ALL_RULES } from './analysis/rules';
import { buildRouteRuns, createRuleContext, enabledRules } from './analysis/rules/rule-context';
import { computeSummaries, type SummaryCacheHooks } from './analysis/summary-engine';
import { AstCache, buildFileCacheKeys, fingerprintConfig, resolveCacheDir } from './cache/ast-cache';
import { indexRepository } from './indexers/index-repo';
import { applyDecisions, DecisionStore, defaultDecisionsPath } from './memory/decision-store';

export interface LoadedConfig {
  config: ProofGateConfig;
  warnings: string[];
  path: string | null;
}

/** Read `.proofgate/config.json`; never throws, always returns a usable config. */
export function loadConfig(rootDir: string, configPath?: string | null): LoadedConfig {
  const target = configPath === undefined ? path.join(rootDir, '.proofgate', 'config.json') : configPath;
  if (!target) return { config: parseConfig({}).config, warnings: [], path: null };

  try {
    if (!fs.existsSync(target)) {
      return { config: parseConfig({}).config, warnings: [], path: null };
    }
    const raw = JSON.parse(fs.readFileSync(target, 'utf8')) as unknown;
    const parsed = parseConfig(raw);
    return { config: parsed.config, warnings: parsed.warnings, path: target };
  } catch (error) {
    return {
      config: parseConfig({}).config,
      warnings: [`could not read ${target}: ${(error as Error).message}; using defaults`],
      path: null,
    };
  }
}

function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const finding of findings) {
    if (seen.has(finding.id)) continue;
    seen.add(finding.id);
    out.push(finding);
  }
  return out;
}

/**
 * Analyse a repository.
 *
 * This is the single entry point used by the CLI, the pre-commit hook, the
 * LSP server and the PR worker — everything goes through the same pipeline:
 * index -> bounded context -> summaries -> route taint runs -> rules -> gate.
 */
export function analyze(options: ScanOptions): ScanResult {
  const started = Date.now();
  const progress = options.onProgress ?? ((): void => undefined);

  const loaded = loadConfig(options.rootDir, options.configPath);
  const config: ProofGateConfig = {
    ...loaded.config,
    maxFiles: options.maxFiles ?? loaded.config.maxFiles,
    maxDepth: options.maxDepth ?? loaded.config.maxDepth,
  };

  const changed = getChangedFiles({
    rootDir: options.rootDir,
    mode: options.mode,
    baseRef: options.baseRef,
    headRef: options.headRef,
  });

  const mode = changed.degraded ? 'full' : options.mode;
  progress(`mode=${mode} changed=${changed.files.length}`);

  const indexed = indexRepository({
    rootDir: options.rootDir,
    config,
    tsconfigPath: options.tsconfigPath,
  });

  const { env, repo, routes } = indexed;
  progress(`indexed ${repo.fileIRs.length} files, ${repo.functions.length} functions, ${routes.length} routes (+${Date.now() - started}ms)`);

  const plan = planContext({
    fileIRs: repo.fileIRs,
    changedFiles: mode === 'full' ? [] : changed.files,
    maxFiles: config.maxFiles,
    maxDepth: config.maxDepth,
  });

  const scope = new Set<string>();
  for (const ref of env.functions.values()) {
    if (plan.inContext.has(ref.relPath)) scope.add(ref.id);
  }

  const analyzer = new FunctionAnalyzer(env);

  // --- content-addressed summary cache (opt-in through `.proofgate/`) ---
  const cacheDir = resolveCacheDir(options.rootDir, options.cacheDir);
  let cache: AstCache | null = null;
  let cacheHooks: SummaryCacheHooks | undefined;
  if (cacheDir) {
    cache = AstCache.open(cacheDir);
    if (cache.recovered) progress(`ast cache was corrupt; rebuilt from scratch`);

    const functionFilePath = new Map<string, string>();
    for (const ref of env.functions.values()) functionFilePath.set(ref.id, ref.relPath);

    const keys = buildFileCacheKeys({
      fileIRs: repo.fileIRs,
      callGraph: repo.callGraph,
      functionFilePath,
      inContext: plan.inContext,
      configFingerprint: fingerprintConfig(config),
    });

    cacheHooks = {
      keyFor: (relPath) => keys.get(relPath),
      read: (key) => cache!.read(key),
      write: (key, entry) => cache!.write(key, entry),
    };
  }

  const summaryStats = computeSummaries(env, analyzer, repo.callGraph, scope, cacheHooks);
  progress(
    `summaries computed for ${env.summaries.size} functions (cache ${summaryStats.hits} hit / ${summaryStats.misses} miss) (+${Date.now() - started}ms)`,
  );

  const contextRoutes = routes.filter((route) => plan.inContext.has(route.filePath));
  const routeRuns = buildRouteRuns(env, analyzer, contextRoutes);
  progress(`route taint runs: ${routeRuns.length} (+${Date.now() - started}ms)`);

  const context = createRuleContext({
    env,
    repo,
    mode,
    inContext: plan.inContext,
    changedFiles: changed.files,
    contextTrace: plan.trace,
    routeRuns,
  });

  const rules = enabledRules(ALL_RULES, config, options.onlyRules);
  const rawFindings = dedupeFindings(rules.flatMap((rule) => rule.run(context)));

  // --- decision memory: suppress what was reviewed, resurface what drifted ---
  const decisionsPath =
    options.decisionsPath === null ? null : (options.decisionsPath ?? defaultDecisionsPath(options.rootDir));
  const store = DecisionStore.open(decisionsPath);
  const applied = applyDecisions(rawFindings, store);
  const findings = applied.findings.sort(compareFindings);

  const counts = { block: 0, warn: 0, pass: 0 };
  for (const finding of findings) {
    if (finding.gateAction === 'BLOCK') counts.block += 1;
    else if (finding.gateAction === 'WARN') counts.warn += 1;
    else counts.pass += 1;
  }

  const gateStatus: GateStatus = counts.block > 0 ? 'BLOCK' : counts.warn > 0 ? 'WARN' : 'PASS';
  const gateReason =
    counts.block > 0
      ? `${counts.block} blocking finding(s)`
      : counts.warn > 0
        ? `${counts.warn} warning(s) need review`
        : 'no findings';

  if (cache) cache.save();

  const warnings = [
    ...loaded.warnings,
    ...changed.warnings,
    ...plan.warnings,
    ...repo.warnings,
    // Partial-AST warnings for the files actually analysed.
    ...repo.fileIRs
      .filter((fileIR) => plan.inContext.has(fileIR.filePath))
      .flatMap((fileIR) => fileIR.warnings.map((warning) => `${fileIR.filePath}: ${warning}`)),
    ...applied.warnings,
    ...(cache ? cache.warnings : []),
    ...(applied.drifted.length > 0
      ? [`${applied.drifted.length} decision(s) suspended because the code changed since they were made`]
      : []),
  ];

  return {
    rootDir: options.rootDir,
    mode,
    gateStatus,
    durationMs: Date.now() - started,
    filesTotal: repo.fileIRs.length,
    filesRead: plan.inContext.size,
    routesScanned: contextRoutes.length,
    filesConsidered: [...plan.inContext].sort(),
    findings,
    contextTrace: plan.trace,
    warnings,
    cacheHits: summaryStats.hits,
    cacheMisses: summaryStats.misses,
    counts,
    decisionSummary: {
      suppressed: applied.suppressed.length,
      drifted: applied.drifted.length,
      resurfaced: applied.resurfaced.length,
    },
    gateReason,
  };
}

/** Full repository scan (no diff, no context cap). */
export function analyzeRepo(options: Omit<ScanOptions, 'mode'> & { mode?: 'full' }): ScanResult {
  return analyze({ ...options, mode: 'full' });
}

/** Staged-diff scan used by the pre-commit hook and the LSP save trigger. */
export function analyzeStagedDiff(options: Omit<ScanOptions, 'mode'>): ScanResult {
  return analyze({ ...options, mode: 'staged' });
}

/** PR-mode scan: `git diff base...head`. */
export function analyzeRange(options: Omit<ScanOptions, 'mode'> & { baseRef: string; headRef: string }): ScanResult {
  return analyze({ ...options, mode: 'range' });
}
