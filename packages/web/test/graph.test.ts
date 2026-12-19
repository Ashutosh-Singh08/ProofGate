import { describe, expect, it } from 'vitest';
import type { AttackPathStep } from '@proofgate/types';
import {
  buildAttackPathGraph,
  dedupeAttackSteps,
  nodeById,
  nodeIdFor,
  sortAttackSteps,
} from '../src/lib/graph';

const step = (
  stepNumber: number,
  kind: AttackPathStep['kind'],
  overrides: Partial<AttackPathStep> = {},
): AttackPathStep => ({
  step: stepNumber,
  kind,
  label: `${kind} ${stepNumber}`,
  detail: `detail ${stepNumber}`,
  filePath: `src/${kind}.js`,
  line: stepNumber * 2,
  ...overrides,
});

const CHAIN: AttackPathStep[] = [
  step(1, 'route', { label: 'GET /api/orders/:id', symbol: 'router' }),
  step(2, 'source', { label: 'req.query.id' }),
  step(3, 'guard', { label: 'requireAuth' }),
  step(4, 'call', { label: 'call to loadOrder' }),
  step(5, 'sink', { label: 'pool.query' }),
];

describe('buildAttackPathGraph', () => {
  it('turns an attack path into nodes and edges (route → source → guards → call chain → sink)', () => {
    const graph = buildAttackPathGraph(CHAIN);

    expect(graph.nodes.map((node) => node.data.kind)).toEqual([
      'route',
      'source',
      'guard',
      'call',
      'sink',
    ]);
    expect(graph.edges).toHaveLength(4);
    expect(graph.edges[0]).toMatchObject({ source: graph.nodes[0].id, target: graph.nodes[1].id });
    expect(graph.edges[3]).toMatchObject({ source: graph.nodes[3].id, target: graph.nodes[4].id });
  });

  it('uses stable, deterministic ids for the same input', () => {
    const first = buildAttackPathGraph(CHAIN);
    const second = buildAttackPathGraph(CHAIN);
    expect(first.nodes.map((node) => node.id)).toEqual(second.nodes.map((node) => node.id));
    expect(first.edges.map((edge) => edge.id)).toEqual(second.edges.map((edge) => edge.id));
    expect(first.nodes[0].id).toBe('attack-1-route');
    expect(first.nodes[4].id).toBe('attack-5-sink');
  });

  it('never produces duplicate node ids, even for repeated (step, kind) pairs', () => {
    const repeated: AttackPathStep[] = [
      step(1, 'call', { label: 'first', line: 1 }),
      step(1, 'call', { label: 'second', line: 2 }),
      step(2, 'call', { label: 'third', line: 3 }),
    ];
    const graph = buildAttackPathGraph(repeated);

    const ids = graph.nodes.map((node) => node.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toEqual(['attack-1-call', 'attack-1-call-2', 'attack-2-call']);

    const edgeIds = graph.edges.map((edge) => edge.id);
    expect(new Set(edgeIds).size).toBe(edgeIds.length);
  });

  it('drops exact duplicate steps', () => {
    const graph = buildAttackPathGraph([CHAIN[0], CHAIN[0], CHAIN[1]]);
    expect(graph.nodes).toHaveLength(2);
    expect(graph.edges).toHaveLength(1);
  });

  it('sorts by step number and keeps the full detail on every node', () => {
    const shuffled = [CHAIN[4], CHAIN[1], CHAIN[0]];
    const graph = buildAttackPathGraph(shuffled);
    expect(graph.nodes.map((node) => node.data.step)).toEqual([1, 2, 5]);
    expect(graph.nodes[0].data).toMatchObject({
      label: 'GET /api/orders/:id',
      filePath: 'src/route.js',
      line: 2,
      symbol: 'router',
      kindLabel: 'Route',
    });
    expect(graph.nodes[0].ariaLabel).toContain('Step 1');
  });

  it('lays the chain out left to right, or top to bottom on request', () => {
    const lr = buildAttackPathGraph(CHAIN);
    expect(lr.nodes.map((node) => node.position)).toEqual([
      { x: 0, y: 0 },
      { x: 260, y: 0 },
      { x: 520, y: 0 },
      { x: 780, y: 0 },
      { x: 1040, y: 0 },
    ]);

    const tb = buildAttackPathGraph(CHAIN, { direction: 'TB', spacing: 100 });
    expect(tb.nodes[1].position).toEqual({ x: 0, y: 100 });
  });

  it('returns an empty graph for an empty attack path', () => {
    expect(buildAttackPathGraph([])).toEqual({ nodes: [], edges: [] });
  });

  it('finds a node by id', () => {
    const graph = buildAttackPathGraph(CHAIN);
    expect(nodeById(graph, 'attack-2-source')?.data.label).toBe('req.query.id');
    expect(nodeById(graph, 'nope')).toBeUndefined();
  });
});

describe('step helpers', () => {
  it('sorts ascending by step and does not mutate the input', () => {
    const input = [step(3, 'call'), step(1, 'route')];
    const sorted = sortAttackSteps(input);
    expect(sorted.map((entry) => entry.step)).toEqual([1, 3]);
    expect(input.map((entry) => entry.step)).toEqual([3, 1]);
  });

  it('dedupes identical steps but keeps steps that differ in any field', () => {
    const a = step(1, 'source');
    const b = step(1, 'source', { line: 99 });
    expect(dedupeAttackSteps([a, { ...a }, b])).toHaveLength(2);
  });

  it('suffixes repeated ids deterministically', () => {
    const seen = new Map<string, number>();
    expect(nodeIdFor(step(2, 'call'), seen)).toBe('attack-2-call');
    expect(nodeIdFor(step(2, 'call'), seen)).toBe('attack-2-call-2');
    expect(nodeIdFor(step(2, 'call'), seen)).toBe('attack-2-call-3');
  });
});
