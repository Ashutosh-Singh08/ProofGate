import type { CallGraph } from '@proofgate/types';
import type { FunctionAnalyzer } from './function-analyzer';
import type { Env } from '../indexers/env';
import { emptySummary, type FunctionRef, type SinkHit, type SummaryEntry } from './types';
import type { SourceSpec } from './types';

/** PRD: cap intra-SCC fixpoint iterations at K = 10. */
const MAX_SCC_ITERATIONS = 10;
const MAX_PARAMETERS = 8;

function hitSignature(hits: SinkHit[]): string {
  return hits
    .map((hit) => `${hit.sinkType}@${hit.filePath}:${hit.line}:${hit.argIndex}:${hit.via.length}`)
    .sort()
    .join(',');
}

function sameSummary(a: SummaryEntry, b: SummaryEntry): boolean {
  if (a.returnsTainted !== b.returnsTainted) return false;
  if (a.unknownReason !== b.unknownReason) return false;
  if (hitSignature(a.unconditionalSinkHits) !== hitSignature(b.unconditionalSinkHits)) return false;

  const keys = new Set([...Object.keys(a.paramToSinkHits), ...Object.keys(b.paramToSinkHits)]);
  for (const key of keys) {
    if (hitSignature(a.paramToSinkHits[Number(key)] ?? []) !== hitSignature(b.paramToSinkHits[Number(key)] ?? [])) {
      return false;
    }
  }

  const returnKeys = new Set([...Object.keys(a.paramToReturn), ...Object.keys(b.paramToReturn)]);
  for (const key of returnKeys) {
    if (a.paramToReturn[Number(key)] !== b.paramToReturn[Number(key)]) return false;
  }

  return true;
}

function allParamSources(ref: FunctionRef): SourceSpec[] {
  return ref.params.map((name, index) => ({
    kind: 'param' as const,
    index,
    name,
    container: true,
    label: `parameter ${name}`,
  }));
}

function computeSummary(env: Env, analyzer: FunctionAnalyzer, ref: FunctionRef, iteration: number): SummaryEntry {
  const entry = emptySummary(ref.id);
  entry.iterations = iteration;

  const parameterCount = ref.node.parameters.length;

  if (parameterCount > MAX_PARAMETERS) {
    const run = analyzer.analyze(ref, allParamSources(ref), null);
    entry.unconditionalSinkHits = run.sinkHits;
    entry.returnsTainted = run.returnsTainted;
    entry.widened = true;
    entry.unknownReason = `function has ${parameterCount} parameters; per-parameter attribution widened`;
    for (let index = 0; index < parameterCount; index += 1) {
      entry.paramToSinkHits[index] = run.sinkHits;
      entry.paramToReturn[index] = run.returnsTainted;
    }
    return entry;
  }

  const base = analyzer.analyze(ref, [], null);
  entry.unconditionalSinkHits = base.sinkHits;
  entry.unknownReason = base.unknownReason;
  entry.widened = base.widened;

  for (let index = 0; index < parameterCount; index += 1) {
    const name = ref.params[index] ?? `arg${index}`;
    const run = analyzer.analyze(
      ref,
      [{ kind: 'param', index, name, container: true, label: `parameter ${name}` }],
      index,
    );
    if (run.sinkHits.length > 0) entry.paramToSinkHits[index] = run.sinkHits;
    entry.paramToReturn[index] = run.returnsTainted;
    if (run.unknownReason) entry.unknownReason ??= run.unknownReason;
    entry.widened = entry.widened || run.widened;
  }

  entry.returnsTainted = Object.values(entry.paramToReturn).some(Boolean);
  return entry;
}

/** Optional persistence hook for summaries (see `cache/ast-cache.ts`). */
export interface SummaryCacheHooks {
  /** Cache key for the file a function lives in; `undefined` = do not cache. */
  keyFor(relPath: string): string | undefined;
  /** Cached summaries for a key, or `undefined` on a miss. */
  read(key: string): ReadonlyMap<string, SummaryEntry> | undefined;
  write(key: string, entry: SummaryEntry): void;
}

export interface SummaryStats {
  /** Functions whose summary came from the cache. */
  hits: number;
  /** Functions that were re-analysed. */
  misses: number;
}

/**
 * Bottom-up interprocedural summaries.
 *
 * `callGraph.sccs` is already in reverse topological order (callees first),
 * so a function is summarised only after everything it calls. Recursive
 * components are iterated to a fixpoint capped at K = 10; unresolved intra-SCC
 * calls widen to UNKNOWN instead of looping forever.
 *
 * When `scope` is provided (bounded context window), functions outside it are
 * not summarised; calls into them widen to UNKNOWN, which the rules report as
 * "needs human review" rather than silently passing.
 *
 * With `cache`, a component whose every function has a valid cached summary is
 * reused wholesale; otherwise the whole component is recomputed, so a cached
 * value never mixes with a fresh one inside an SCC fixpoint.
 */
export function computeSummaries(
  env: Env,
  analyzer: FunctionAnalyzer,
  callGraph: CallGraph,
  scope?: Set<string>,
  cache?: SummaryCacheHooks,
): SummaryStats {
  const stats: SummaryStats = { hits: 0, misses: 0 };

  for (const component of callGraph.sccs) {
    const scoped = scope ? component.filter((id) => scope.has(id)) : component;
    if (scoped.length === 0) continue;

    const refs = scoped
      .map((id) => env.functions.get(id))
      .filter((ref): ref is FunctionRef => Boolean(ref) && Boolean(ref!.node.body));

    if (cache && refs.length > 0 && loadFromCache(env, cache, refs)) {
      stats.hits += refs.length;
      continue;
    }

    let changed = true;
    let iteration = 0;

    while (changed && iteration < MAX_SCC_ITERATIONS) {
      changed = false;
      iteration += 1;

      for (const functionId of scoped) {
        const ref = env.functions.get(functionId);
        if (!ref || !ref.node.body) continue;

        const next = computeSummary(env, analyzer, ref, iteration);
        const previous = env.summaries.get(functionId);
        if (!previous || !sameSummary(previous, next)) {
          env.summaries.set(functionId, next);
          changed = true;
        }
      }
    }

    if (changed) {
      // Still unstable after K iterations: keep the last result but flag it.
      for (const functionId of scoped) {
        const summary = env.summaries.get(functionId);
        if (summary) {
          summary.widened = true;
          summary.unknownReason ??= 'recursive component did not stabilise within 10 iterations';
        }
      }
    }

    stats.misses += refs.length;

    if (cache) {
      for (const ref of refs) {
        const key = cache.keyFor(ref.relPath);
        const summary = env.summaries.get(ref.id);
        if (key && summary) cache.write(key, summary);
      }
    }
  }

  return stats;
}

/** Reuse a whole component from the cache, or fail atomically. */
function loadFromCache(env: Env, cache: SummaryCacheHooks, refs: FunctionRef[]): boolean {
  const loaded: SummaryEntry[] = [];

  for (const ref of refs) {
    const key = cache.keyFor(ref.relPath);
    if (!key) return false;
    const entry = cache.read(key)?.get(ref.id);
    if (!entry) return false;
    loaded.push(entry);
  }

  for (const entry of loaded) {
    // Copy: the caller owns what it puts into `env.summaries`.
    env.summaries.set(entry.functionId, structuredClone(entry));
  }
  return true;
}
