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
 */
export function computeSummaries(
  env: Env,
  analyzer: FunctionAnalyzer,
  callGraph: CallGraph,
  scope?: Set<string>,
): void {
  for (const component of callGraph.sccs) {
    const scoped = scope ? component.filter((id) => scope.has(id)) : component;
    if (scoped.length === 0) continue;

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
  }
}
