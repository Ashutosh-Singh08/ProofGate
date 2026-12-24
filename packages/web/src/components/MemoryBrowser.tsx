'use client';

/**
 * Browser-data mode of the decision-memory page (see `lib/static-mode.ts`).
 * Same loader as the server-rendered page, run in the browser through the
 * same-origin proxy.
 */

import { useEffect, useState } from 'react';
import MemoryClient from './MemoryClient';
import { ApiErrorNotice } from './StateNotice';
import { createBrowserApi, PROXY_BASE_URL } from '../lib/browser-api';
import { loadMemoryData, type MemoryData } from '../lib/loaders';
import { toLoadError, type LoadError } from '../lib/load-error';

type State =
  | { kind: 'loading' }
  | { kind: 'ready'; data: MemoryData }
  | { kind: 'error'; error: LoadError };

function queryParam(name: string): string | undefined {
  if (typeof window === 'undefined') return undefined;
  const value = new URLSearchParams(window.location.search).get(name);
  return value && value.length > 0 ? value : undefined;
}

export default function MemoryBrowser() {
  const [state, setState] = useState<State>({ kind: 'loading' });

  useEffect(() => {
    let cancelled = false;
    const api = createBrowserApi('live');
    loadMemoryData(api, { repoId: queryParam('repoId') })
      .then((data) => {
        if (!cancelled) setState({ kind: 'ready', data });
      })
      .catch((err: unknown) => {
        if (!cancelled) setState({ kind: 'error', error: toLoadError(err) });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (state.kind === 'loading') {
    return <p className="pg-muted">Loading decision memory…</p>;
  }
  if (state.kind === 'error') {
    return <ApiErrorNotice error={state.error} apiUrl={PROXY_BASE_URL} what="decision memory" />;
  }

  const { data } = state;
  if (!data) return <p className="pg-muted">Nothing was returned.</p>;

  return (
    <MemoryClient
      mode="live"
      repoId={data.repoId}
      initialDecisions={data.decisions}
      initialDriftQueue={data.driftQueue}
    />
  );
}
