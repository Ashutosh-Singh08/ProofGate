'use client';

/**
 * Interactive attack-path explorer.
 *
 * Renders `finding.attackPath` with React Flow and keeps a keyboard-accessible
 * step list next to it: clicking a node or a step button shows that step's
 * detail (kind, label, explanation, file and line).
 */

import { useMemo, useState } from 'react';
import { Handle, Position, ReactFlow, ReactFlowProvider, type Edge, type Node, type NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { AttackPathStep } from '@proofgate/types';
import { buildAttackPathGraph, type AttackNodeData } from '../lib/graph';

export type AttackStepNode = Node<AttackNodeData & { selected: boolean }, 'attackStep'>;

function AttackStepNodeView({ data }: NodeProps<AttackStepNode>) {
  return (
    <div className={`pg-node${data.selected ? ' pg-node--selected' : ''}`}>
      <Handle type="target" position={Position.Left} isConnectable={false} />
      <span className={`pg-node__badge pg-kind-${data.kind}`}>{data.kindLabel}</span>
      <span className="pg-node__label">{data.label}</span>
      <span className="pg-node__meta">
        {data.filePath}:{data.line}
      </span>
      <Handle type="source" position={Position.Right} isConnectable={false} />
    </div>
  );
}

const nodeTypes = { attackStep: AttackStepNodeView };

export interface AttackPathGraphProps {
  steps: readonly AttackPathStep[];
  /** Accessible name for the graph region. */
  ariaLabel: string;
  /** Shown above the graph. */
  title?: string;
  height?: number;
}

function AttackPathFlow({ steps, ariaLabel, title, height = 320 }: AttackPathGraphProps) {
  const graph = useMemo(() => buildAttackPathGraph(steps), [steps]);
  const [selectedId, setSelectedId] = useState<string | null>(graph.nodes[0]?.id ?? null);

  const nodes = useMemo<AttackStepNode[]>(
    () =>
      graph.nodes.map((node) => ({
        ...node,
        type: 'attackStep' as const,
        focusable: true,
        data: { ...node.data, selected: node.id === selectedId },
      })),
    [graph, selectedId],
  );

  const edges = useMemo<Edge[]>(
    () => graph.edges.map((edge) => ({ ...edge, selectable: false })),
    [graph],
  );

  const selected = graph.nodes.find((node) => node.id === selectedId) ?? graph.nodes[0];

  if (graph.nodes.length === 0) {
    return (
      <section className="pg-graph" aria-label={ariaLabel}>
        <p className="pg-muted">This finding has no attack path steps.</p>
      </section>
    );
  }

  return (
    <section className="pg-graph" aria-label={ariaLabel}>
      {title ? <h3 className="pg-graph__title">{title}</h3> : null}
      <div className="pg-flow" style={{ height }}>
        <ReactFlowProvider>
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            fitView
            nodesDraggable={false}
            nodesConnectable={false}
            elementsSelectable
            colorMode="system"
            onNodeClick={(_event, node) => setSelectedId(node.id)}
            proOptions={{ hideAttribution: false }}
          />
        </ReactFlowProvider>
      </div>

      <ol className="pg-steplist">
        {graph.nodes.map((node) => (
          <li key={node.id}>
            <button
              type="button"
              className={`pg-steplist__button${node.id === selected?.id ? ' is-selected' : ''}`}
              aria-pressed={node.id === selected?.id}
              aria-controls="pg-step-detail"
              onClick={() => setSelectedId(node.id)}
            >
              <span className={`pg-node__badge pg-kind-${node.data.kind}`}>{node.data.kindLabel}</span>
              <span className="pg-steplist__label">{node.data.label}</span>
            </button>
          </li>
        ))}
      </ol>

      <div id="pg-step-detail" className="pg-stepdetail" aria-live="polite">
        {selected ? (
          <>
            <p className="pg-stepdetail__head">
              <span className={`pg-node__badge pg-kind-${selected.data.kind}`}>
                {selected.data.kindLabel}
              </span>
              <strong>
                Step {selected.data.step}: {selected.data.label}
              </strong>
            </p>
            <p>{selected.data.detail}</p>
            <p className="pg-muted pg-mono">
              {selected.data.filePath}:{selected.data.line}
              {selected.data.symbol ? ` — ${selected.data.symbol}` : ''}
            </p>
          </>
        ) : (
          <p className="pg-muted">Select a step to see its detail.</p>
        )}
      </div>
    </section>
  );
}

export default function AttackPathGraph(props: AttackPathGraphProps) {
  return <AttackPathFlow {...props} />;
}
