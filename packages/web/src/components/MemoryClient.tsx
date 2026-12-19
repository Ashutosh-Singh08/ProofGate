'use client';

/**
 * Tab 2 — decision memory.
 *
 * The drift review queue is the server-filtered `status=suspended_drift` view;
 * revoke (`status: "revoked"`) and restore (`status: "active"`) go through
 * `PATCH /api/decisions/:id`. Every card shows the rationale, the structure key
 * (`ruleCwe` + `filePath` + `symbolName` + `astHash`) and the drift reason.
 */

import { useCallback, useMemo, useState } from 'react';
import type { DecisionRecord, DriftStatus } from '@proofgate/types';
import { ApiError } from '../lib/api';
import { createBrowserApi, type DataMode } from '../lib/browser-api';
import {
  decisionTypeLabel,
  driftStatusLabel,
  formatDateTime,
  shortSha,
} from '../lib/format';

export interface MemoryClientProps {
  mode: DataMode;
  repoId: string | null;
  initialDecisions: DecisionRecord[];
  /** Server-filtered `suspended_drift` queue. */
  initialDriftQueue: DecisionRecord[];
}

interface ActionState {
  id: string;
  kind: 'revoke' | 'restore';
}

function errorText(err: unknown): string {
  if (err instanceof ApiError) {
    return `${err.code} (${err.status}): ${err.message}`;
  }
  return err instanceof Error ? err.message : String(err);
}

function applyUpdate(items: DecisionRecord[], updated: DecisionRecord): DecisionRecord[] {
  return items.map((item) => (item.id === updated.id ? updated : item));
}

function DecisionCard({
  decision,
  mode,
  busy,
  onAction,
}: {
  decision: DecisionRecord;
  mode: DataMode;
  busy: boolean;
  onAction: (decision: DecisionRecord, kind: 'revoke' | 'restore') => void;
}) {
  const canRevoke = decision.status === 'active';
  const canRestore = decision.status !== 'active';
  return (
    <article className="pg-decision" aria-label={`Decision ${decision.id}`}>
      <header>
        <p className="pg-finding__badges">
          <span className={`pg-badge pg-badge--drift-${decision.status}`}>
            {driftStatusLabel(decision.status)}
          </span>
          <span className="pg-badge">{decisionTypeLabel(decision.decisionType)}</span>
          <span className="pg-badge">{decision.ruleCwe}</span>
        </p>
        <h3>
          <code className="pg-mono">{decision.filePath}</code>
          {decision.symbolName ? <span className="pg-muted"> — {decision.symbolName}</span> : null}
        </h3>
      </header>

      <p className="pg-decision__rationale">
        <strong>Rationale:</strong> {decision.rationale.trim() || '— none recorded —'}
      </p>

      {decision.driftReason ? (
        <p className="pg-decision__drift">
          <strong>Drift:</strong> {decision.driftReason}
        </p>
      ) : null}

      <p className="pg-muted pg-mono">
        id {decision.id} · astHash {shortSha(decision.astHash, 12)} · decided by{' '}
        {decision.decidedBy} · created {formatDateTime(decision.createdAt)}
        {decision.expiresAt ? ` · expires ${formatDateTime(decision.expiresAt)}` : ' · never expires'}
      </p>

      <div className="pg-decision__actions">
        <button
          type="button"
          className="pg-button"
          onClick={() => onAction(decision, 'revoke')}
          disabled={mode === 'demo' || busy || !canRevoke}
        >
          Revoke
        </button>
        <button
          type="button"
          className="pg-button pg-button--ghost"
          onClick={() => onAction(decision, 'restore')}
          disabled={mode === 'demo' || busy || !canRestore}
        >
          Restore
        </button>
        {busy ? <span className="pg-muted">saving…</span> : null}
        {mode === 'demo' ? <span className="pg-muted">disabled in demo mode</span> : null}
      </div>
    </article>
  );
}

export default function MemoryClient({
  mode,
  repoId,
  initialDecisions,
  initialDriftQueue,
}: MemoryClientProps) {
  const [decisions, setDecisions] = useState<DecisionRecord[]>(initialDecisions);
  const [driftQueue, setDriftQueue] = useState<DecisionRecord[]>(initialDriftQueue);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const order = useMemo(
    () => ({
      active: 0,
      suspended_drift: 1,
      expired: 2,
      revoked: 3,
    }) as Record<DriftStatus, number>,
    [],
  );

  const sorted = useMemo(
    () =>
      [...decisions].sort(
        (a, b) =>
          order[a.status] - order[b.status] ||
          (a.createdAt < b.createdAt ? 1 : a.createdAt > b.createdAt ? -1 : 0),
      ),
    [decisions, order],
  );

  const onAction = useCallback(
    async (decision: DecisionRecord, kind: 'revoke' | 'restore') => {
      if (!decision) return;
      setBusyId(decision.id);
      setError(null);
      setNotice(null);
      try {
        const api = createBrowserApi(mode);
        const updated = await api.patchDecision(
          decision.id,
          kind === 'revoke' ? 'revoked' : 'active',
        );
        setDecisions((previous) => applyUpdate(previous, updated));
        setDriftQueue((previous) =>
          updated.status === 'suspended_drift'
            ? previous.some((item) => item.id === updated.id)
              ? applyUpdate(previous, updated)
              : previous
            : previous.filter((item) => item.id !== updated.id),
        );
        setNotice(`Decision ${updated.id} is now ${driftStatusLabel(updated.status).toLowerCase()}.`);
      } catch (err) {
        setError(errorText(err));
      } finally {
        setBusyId(null);
      }
    },
    [mode],
  );

  if (!repoId) {
    return <p className="pg-muted">No repository was returned by the API.</p>;
  }

  return (
    <div className="pg-memory">
      <section aria-label="Drift review queue">
        <h2>Drift review queue</h2>
        <p className="pg-muted">
          Decisions whose recorded AST hash no longer matches the code. The finding resurfaced, so
          the decision needs a human again.
        </p>
        {driftQueue.length === 0 ? (
          <p className="pg-muted">Nothing is suspended by drift.</p>
        ) : (
          <div className="pg-decisionlist">
            {driftQueue.map((decision) => (
              <DecisionCard
                key={decision.id}
                decision={decision}
                mode={mode}
                busy={busyId === decision.id}
                onAction={onAction}
              />
            ))}
          </div>
        )}
      </section>

      <section aria-label="All decisions">
        <h2>All decisions</h2>
        {sorted.length === 0 ? (
          <p className="pg-muted">The API returned no decisions for this repository.</p>
        ) : (
          <div className="pg-decisionlist">
            {sorted.map((decision) => (
              <DecisionCard
                key={decision.id}
                decision={decision}
                mode={mode}
                busy={busyId === decision.id}
                onAction={onAction}
              />
            ))}
          </div>
        )}
      </section>

      {error ? (
        <p className="pg-error" role="alert">
          PATCH /api/decisions failed — {error}
        </p>
      ) : null}
      {notice ? (
        <p className="pg-success" role="status">
          {notice}
        </p>
      ) : null}

      <p className="pg-muted">
        Repository <code className="pg-mono">{repoId}</code> — showing the records the API returned
        at page load. Revoke and restore re-read the record the server sends back.
      </p>
    </div>
  );
}
