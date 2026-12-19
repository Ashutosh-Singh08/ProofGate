import ts from 'typescript';
import type { CallEdge, CallGraph } from '@proofgate/types';
import type { Env } from './env';

/**
 * Iterative Tarjan strongly-connected-components.
 *
 * Returns components in reverse topological order of the condensation: for
 * caller -> callee edges that means callees come first, which is exactly the
 * order the summary engine needs.
 */
export function tarjanSCC(nodes: string[], edges: Array<{ from: string; to: string }>): string[][] {
  const adjacency = new Map<string, string[]>();
  for (const node of nodes) adjacency.set(node, []);
  for (const edge of edges) {
    const list = adjacency.get(edge.from);
    if (list) list.push(edge.to);
  }

  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const components: string[][] = [];
  let counter = 0;

  for (const root of nodes) {
    if (index.has(root)) continue;

    const callStack: Array<{ node: string; childIndex: number }> = [{ node: root, childIndex: 0 }];
    index.set(root, counter);
    low.set(root, counter);
    counter += 1;
    stack.push(root);
    onStack.add(root);

    while (callStack.length > 0) {
      const frame = callStack[callStack.length - 1]!;
      const neighbours = adjacency.get(frame.node) ?? [];

      if (frame.childIndex < neighbours.length) {
        const next = neighbours[frame.childIndex]!;
        frame.childIndex += 1;

        if (!index.has(next)) {
          index.set(next, counter);
          low.set(next, counter);
          counter += 1;
          stack.push(next);
          onStack.add(next);
          callStack.push({ node: next, childIndex: 0 });
        } else if (onStack.has(next)) {
          low.set(frame.node, Math.min(low.get(frame.node)!, index.get(next)!));
        }
        continue;
      }

      callStack.pop();
      const parent = callStack[callStack.length - 1];
      if (parent) {
        low.set(parent.node, Math.min(low.get(parent.node)!, low.get(frame.node)!));
      }

      if (low.get(frame.node) === index.get(frame.node)) {
        const component: string[] = [];
        while (stack.length > 0) {
          const popped = stack.pop()!;
          onStack.delete(popped);
          component.push(popped);
          if (popped === frame.node) break;
        }
        components.push(component);
      }
    }
  }

  return components;
}

/** Build the cross-file call graph (caller -> callee) using the type checker. */
export function buildCallGraph(env: Env): CallGraph {
  const nodes = [...env.functions.keys()];
  const edges: CallEdge[] = [];
  const seen = new Set<string>();

  for (const ref of env.functions.values()) {
    const sourceFile = ref.node.getSourceFile();

    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const calleeId = env.resolveFunctionId(node.expression);
        const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        const calleeName = node.expression.getText(sourceFile).slice(0, 80);

        if (calleeId) {
          const key = `${ref.id}->${calleeId}@${line}`;
          if (!seen.has(key)) {
            seen.add(key);
            edges.push({
              from: ref.id,
              to: calleeId,
              resolved: true,
              calleeName,
              filePath: ref.relPath,
              callSiteLine: line,
            });
          }
        } else {
          const key = `${ref.id}->external:${calleeName}@${line}`;
          if (!seen.has(key)) {
            seen.add(key);
            edges.push({
              from: ref.id,
              to: `external:${calleeName}`,
              resolved: false,
              calleeName,
              filePath: ref.relPath,
              callSiteLine: line,
            });
          }
        }
      }
      ts.forEachChild(node, visit);
    };

    if (ref.node.body) ts.forEachChild(ref.node.body, visit);
  }

  const internalEdges = edges.filter((edge) => edge.resolved).map((edge) => ({ from: edge.from, to: edge.to }));
  const sccs = tarjanSCC(nodes, internalEdges);

  return {
    nodes,
    edges,
    sccs,
    condensationOrder: sccs.map((component) => component[0]!),
  };
}
