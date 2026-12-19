import { describe, expect, it } from 'vitest';
import { tarjanSCC } from '../src/indexers/call-graph';

describe('Tarjan SCC', () => {
  it('orders components callees-first for caller -> callee edges', () => {
    const nodes = ['a', 'b', 'c'];
    const edges = [
      { from: 'a', to: 'b' },
      { from: 'b', to: 'c' },
    ];
    const sccs = tarjanSCC(nodes, edges);
    const order = sccs.map((component) => component[0]);
    expect(order.indexOf('c')).toBeLessThan(order.indexOf('b'));
    expect(order.indexOf('b')).toBeLessThan(order.indexOf('a'));
  });

  it('groups mutual recursion into one component', () => {
    const nodes = ['a', 'b', 'c'];
    const edges = [
      { from: 'a', to: 'b' },
      { from: 'b', to: 'a' },
      { from: 'b', to: 'c' },
    ];
    const sccs = tarjanSCC(nodes, edges);
    const cyclic = sccs.find((component) => component.length > 1);
    expect(cyclic).toBeDefined();
    expect([...cyclic!].sort()).toEqual(['a', 'b']);
  });

  it('handles a self-recursive function', () => {
    const sccs = tarjanSCC(['a'], [{ from: 'a', to: 'a' }]);
    expect(sccs).toHaveLength(1);
    expect(sccs[0]).toEqual(['a']);
  });

  it('handles a deep chain without stack overflow', () => {
    const nodes = Array.from({ length: 5000 }, (_, index) => `f${index}`);
    const edges = nodes.slice(0, -1).map((node, index) => ({ from: node, to: nodes[index + 1]! }));
    const sccs = tarjanSCC(nodes, edges);
    expect(sccs).toHaveLength(5000);
    expect(sccs[0]![0]).toBe('f4999');
  });

  it('returns isolated nodes as single-member components', () => {
    const sccs = tarjanSCC(['a', 'b'], []);
    expect(sccs).toHaveLength(2);
  });
});
