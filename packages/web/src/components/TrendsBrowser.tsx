'use client';

/**
 * Browser-data mode of the trends page (see `lib/static-mode.ts`). Same loader
 * as the server-rendered page, run in the browser through the same-origin
 * proxy; `TrendsView` renders exactly what the API returned.
 */

import { useEffect, useState } from 'react';
import TrendsView from './TrendsView';
import { ApiErrorNotice } from './StateNotice';
import { createBrowserApi, PROXY_BASE_URL } from '../lib/browser-api';
import { loadTrendsData, parseDays, type TrendsData } from '../lib/loaders';
import { toLoadError, type LoadError } from '../lib/load-error';

type State =
  | { kind: 'loading' }
  | { kind: 'ready'; data: TrendsData }
  | { kind: 'error'; error: LoadError };

function queryParam(name: string): string | undefined {
  if (typeof window === 'undefined') return undefined;
  const value = new URLSearchParams(window.location.search).get(name);
  return value && value.length > 0 ? value : undefined;
}

export default function TrendsBrowser() {
  const [state, setState] = useState<State>({ kind: 'loading' });

  useEffect(() => {
    let cancelled = false;
    const api = createBrowserApi('live');
    loadTrendsData(api, { repoId: queryParam('repoId'), days: parseDays(queryParam('days')) })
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
    return <p className="pg-muted">Loading trends…</p>;
  }
  if (state.kind === 'error') {
    return <ApiErrorNotice error={state.error} apiUrl={PROXY_BASE_URL} what="trends" />;
  }

  const { data } = state;
  if (!data) return <p className="pg-muted">Nothing was returned.</p>;

  return (
    <>
      <p className="pg-muted">
        Window: {data.days} days · repository <code className="pg-mono">{data.repoId ?? '—'}</code>
      </p>
      <TrendsView trends={data.trends} scans={data.scans} days={data.days} />
    </>
  );
}
