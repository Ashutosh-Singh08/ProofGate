/**
 * Attack-path tree model (pure — no `vscode` import).
 *
 * Shape: Route -> Source -> call chain -> Sink, built from the findings the
 * server returns for `proofgate/latestFindings`. Steps the engine did not
 * record are never invented: a missing source or sink shows up as an explicit
 * "not recorded" node so the tree never claims evidence it does not have.
 */

import type { AttackPathStepDto, FindingDto, GateAction } from './protocol';

export type AttackPathNodeKind = 'route' | 'source' | 'call' | 'sink';

export interface AttackPathNode {
  id: string;
  kind: AttackPathNodeKind;
  label: string;
  description: string;
  detail?: string;
  filePath?: string;
  line?: number;
  findingId?: string;
  gateAction?: GateAction;
  children: AttackPathNode[];
}

const CALL_KINDS = new Set(['call', 'guard', 'sanitizer']);

/** `src/routes/users.js#GET:/api/users/:id` -> `GET /api/users/:id`. */
export function routeLabel(routeId: string): string {
  const hash = routeId.indexOf('#');
  if (hash === -1) return routeId;
  const rest = routeId.slice(hash + 1);
  const colon = rest.indexOf(':');
  if (colon === -1) return rest;
  return `${rest.slice(0, colon)} ${rest.slice(colon + 1)}`;
}

function stepNode(
  kind: AttackPathNodeKind,
  finding: FindingDto,
  step: AttackPathStepDto,
  index: number,
): AttackPathNode {
  return {
    id: `${finding.id}:${kind}:${index}`,
    kind,
    label: step.label,
    description: `${step.filePath}:${step.line}`,
    detail: step.detail,
    filePath: step.filePath,
    line: step.line,
    findingId: finding.id,
    gateAction: finding.gateAction,
    children: [],
  };
}

/**
 * One linear chain per finding: source -> intermediate steps -> sink.
 *
 * The `route` step is not repeated here: it is the top level of the tree
 * ({@link buildAttackPathTree} reads it to label the route node).
 */
export function buildFindingChain(finding: FindingDto): AttackPathNode[] {
  const steps = [...finding.attackPath].sort((a, b) => a.step - b.step);
  const source = steps.find((step) => step.kind === 'source');
  const sink = steps.find((step) => step.kind === 'sink');
  const intermediates = steps.filter((step) => CALL_KINDS.has(step.kind));

  const sourceNode: AttackPathNode = source
    ? stepNode('source', finding, source, 0)
    : {
        id: `${finding.id}:source:missing`,
        kind: 'source',
        label: 'source not recorded',
        description: finding.symbolName,
        detail: 'The engine reported no source step for this finding.',
        findingId: finding.id,
        gateAction: finding.gateAction,
        children: [],
      };

  const chain: AttackPathNode[] = [sourceNode];
  intermediates.forEach((step, index) => {
    const node = stepNode('call', finding, step, index + 1);
    chain[chain.length - 1]!.children.push(node);
    chain.push(node);
  });

  if (sink) {
    chain[chain.length - 1]!.children.push(stepNode('sink', finding, sink, steps.length));
  }

  return [sourceNode];
}

/** The whole tree: one route node per route, one chain per finding under it. */
export function buildAttackPathTree(findings: FindingDto[]): AttackPathNode[] {
  const routes = new Map<string, AttackPathNode>();
  const order: string[] = [];

  for (const finding of findings) {
    const key = finding.routeId ?? `${finding.filePath}#${finding.symbolName}`;
    const routeStep = finding.attackPath.find((step) => step.kind === 'route');
    let route = routes.get(key);
    if (!route) {
      route = {
        id: `route:${key}`,
        kind: 'route',
        label: finding.routeId ? routeLabel(finding.routeId) : (routeStep?.label ?? finding.symbolName),
        description: finding.routeId ? `${finding.filePath}:${finding.startLine}` : finding.filePath,
        detail: finding.title,
        filePath: finding.filePath,
        line: finding.startLine,
        gateAction: finding.gateAction,
        children: [],
      };
      routes.set(key, route);
      order.push(key);
    }
    route.children.push(...buildFindingChain(finding));
  }

  return order.map((key) => routes.get(key)!);
}

/** Flat list of every node, parents before children (handy for tests). */
export function flatten(nodes: AttackPathNode[]): AttackPathNode[] {
  const out: AttackPathNode[] = [];
  const walk = (list: AttackPathNode[]): void => {
    for (const node of list) {
      out.push(node);
      walk(node.children);
    }
  };
  walk(nodes);
  return out;
}
