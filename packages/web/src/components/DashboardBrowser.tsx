'use client';

/**
 * Browser-data mode of the dashboard page (see `lib/static-mode.ts`).
 *
 * The static export has no server to read the session cookie, so the same
 * loader the server-rendered page uses (`loadDashboardData`) runs here with a
 * client that goes through the same-origin proxy. Every later interaction —
 * selecting a scan, pagination, the verification runner — is already client
 * side in `DashboardClient`.
 *
 * Nothing is faked: an unreachable API or a missing session renders the same
 * explicit state the server-rendered page renders.
 */

import { useEffect, useState } from 'react';
import DashboardClient from './DashboardClient';
import { ApiErrorNotice } from './StateNotice';
import { createBrowserApi, PROXY_BASE_URL } from '../lib/browser-api';
import { loadDashboardData, type DashboardData } from '../lib/loaders';
import { toLoadError, type LoadError } from '../lib/load-error';

type State =
  | { kind: 'loading' }
  | { kind: 'ready'; data: DashboardData }
  | { kind: 'error'; error: LoadError };

function queryParam(name: string): string | undefined {
  if (typeof window === 'undefined') return undefined;
  const value = new URLSearchParams(window.location.search).get(name);
  return value && value.length > 0 ? value : undefined;
}

export default function DashboardBrowser() {
  const [state, setState] = useState<State>({ kind: 'loading' });

  useEffect(() => {
    let cancelled = false;
    const api = createBrowserApi('live');
    loadDashboardData(api, { repoId: queryParam('repoId'), scan: queryParam('scan') })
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
    return <p className="pg-muted">Loading the scan list…</p>;
  }
  if (state.kind === 'error') {
    return <ApiErrorNotice error={state.error} apiUrl={PROXY_BASE_URL} what="the scan list" />;
  }

  const { data } = state;
  if (!data) return <p className="pg-muted">Nothing was returned.</p>;

  return (
    <DashboardClient
      mode="live"
      repoId={data.repoId}
      initialScans={data.scans}
      initialNextCursor={data.nextCursor}
      initialDetail={data.detail}
      demoJobs={[]}
    />
  );
}
