/**
 * Attack path -> React Flow graph.
 *
 * The engine already emits the chain in the order the taint actually travelled
 * (`finding.attackPath`, 1-based `step`). This module only turns it into nodes
 * and edges with deterministic ids and a deterministic layout — the same
 * finding always produces the same graph, and duplicate steps can never create
 * duplicate node ids.
 */

import type { AttackPathStep, AttackPathStepKind } from '@proofgate/types';
import { attackKindLabel } from './format';

export interface AttackNodeData extends Record<string, unknown> {
  index: number;
  step: number;
  kind: AttackPathStepKind;
  kindLabel: string;
  label: string;
  detail: string;
  filePath: string;
  line: number;
  symbol?: string;
}

export interface AttackGraphNode {
  id: string;
  type: 'default';
  position: { x: number; y: number };
  data: AttackNodeData;
  selected?: boolean;
  /** Rendered by React Flow as the node's accessible name. */
  ariaLabel: string;
}

export interface AttackGraphEdge {
  id: string;
  source: string;
  target: string;
  type: 'smoothstep';
  animated: boolean;
}

export interface AttackPathGraph {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
}

export interface BuildGraphOptions {
  /** `LR` (default) lays the chain out left to right, `TB` top to bottom. */
  direction?: 'LR' | 'TB';
  /** Horizontal/vertical spacing between consecutive steps. */
  spacing?: number;
}

const DEFAULT_SPACING = 260;

function stepKey(step: AttackPathStep): string {
  return [step.step, step.kind, step.label, step.filePath, step.line, step.symbol ?? ''].join('\u0000');
}

/**
 * Order used for the chain: ascending `step` number, ties broken by the order
 * the engine emitted (stable sort).
 */
export function sortAttackSteps(steps: readonly AttackPathStep[]): AttackPathStep[] {
  return [...steps].sort((a, b) => a.step - b.step);
}

/** Drop exact duplicates while keeping the first occurrence. */
export function dedupeAttackSteps(steps: readonly AttackPathStep[]): AttackPathStep[] {
  const seen = new Set<string>();
  const out: AttackPathStep[] = [];
  for (const step of steps) {
    const key = stepKey(step);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(step);
  }
  return out;
}

/**
 * Stable node id: `attack-<step>-<kind>`, with an occurrence suffix when the
 * same `(step, kind)` pair appears more than once.
 */
export function nodeIdFor(step: AttackPathStep, seen: Map<string, number>): string {
  const base = `attack-${step.step}-${step.kind}`;
  const previous = seen.get(base) ?? 0;
  seen.set(base, previous + 1);
  return previous === 0 ? base : `${base}-${previous + 1}`;
}

export function buildAttackPathGraph(
  steps: readonly AttackPathStep[],
  options: BuildGraphOptions = {},
): AttackPathGraph {
  const direction = options.direction ?? 'LR';
  const spacing = options.spacing ?? DEFAULT_SPACING;
  const ordered = dedupeAttackSteps(sortAttackSteps(steps));

  const seen = new Map<string, number>();
  const nodes: AttackGraphNode[] = ordered.map((step, index) => ({
    id: nodeIdFor(step, seen),
    type: 'default' as const,
    position:
      direction === 'LR' ? { x: index * spacing, y: 0 } : { x: 0, y: index * spacing },
    data: {
      index,
      step: step.step,
      kind: step.kind,
      kindLabel: attackKindLabel(step.kind),
      label: step.label,
      detail: step.detail,
      filePath: step.filePath,
      line: step.line,
      ...(step.symbol ? { symbol: step.symbol } : {}),
    },
    ariaLabel: `Step ${step.step}, ${attackKindLabel(step.kind)}: ${step.label}`,
  }));

  const edgeIds = new Set<string>();
  const edges: AttackGraphEdge[] = [];
  for (let i = 1; i < nodes.length; i += 1) {
    const source = nodes[i - 1].id;
    const target = nodes[i].id;
    const id = `edge:${source}->${target}`;
    if (source === target || edgeIds.has(id)) continue;
    edgeIds.add(id);
    edges.push({ id, source, target, type: 'smoothstep', animated: true });
  }

  return { nodes, edges };
}

/** Node id -> node, for click handling in the client component. */
export function nodeById(graph: AttackPathGraph, id: string): AttackGraphNode | undefined {
  return graph.nodes.find((node) => node.id === id);
}
