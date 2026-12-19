/**
 * Server-side data loading for App Router pages.
 *
 * A page asks for exactly one thing — either the live API or the committed
 * demo fixtures — and gets back a tagged result. The mode is decided once, per
 * request, from `PROOFGATE_DEMO`; a page therefore never mixes the two.
 *
 * When the API cannot be reached, or answers `401`, the result carries the
 * failure and the page renders an explicit state instead of falling back to
 * sample data (`docs/API.md` "always honest" — an unreachable API is not an
 * invitation to show a fake repository).
 */

import { cookies } from 'next/headers';
import {
  ApiError,
  createApiClient,
  isDemoEnabled,
  resolveApiUrl,
  type ApiClient,
  type ProofGateEnv,
} from './api';

export type DataModeName = 'demo' | 'live';

export interface LoadError {
  code: string;
  message: string;
  status: number;
  /** The API could not be reached at all. */
  unreachable: boolean;
  /** The API is reachable but the caller is not signed in. */
  unauthorized: boolean;
}

export interface LoadState<T> {
  mode: DataModeName;
  apiUrl: string;
  data: T | null;
  error: LoadError | null;
}

export function currentMode(env: ProofGateEnv = process.env): DataModeName {
  return isDemoEnabled(env) ? 'demo' : 'live';
}

/** Server client that forwards the browser's `pg_session` cookie. */
export async function serverApiClient(): Promise<ApiClient> {
  const jar = await cookies();
  const cookie = jar
    .getAll()
    .map((entry) => `${entry.name}=${entry.value}`)
    .join('; ');
  return createApiClient({
    baseUrl: resolveApiUrl(),
    cookie: cookie.length > 0 ? cookie : undefined,
    timeoutMs: 10_000,
  });
}

function toLoadError(err: unknown): LoadError {
  if (err instanceof ApiError) {
    return {
      code: err.code,
      message: err.message,
      status: err.status,
      unreachable: err.isUnreachable,
      unauthorized: err.isUnauthorized,
    };
  }
  return {
    code: 'internal',
    message: err instanceof Error ? err.message : String(err),
    status: 0,
    unreachable: false,
    unauthorized: false,
  };
}

export async function loadData<T>(options: {
  live: (api: ApiClient) => Promise<T>;
  demo: () => T;
}): Promise<LoadState<T>> {
  const mode = currentMode();
  const apiUrl = resolveApiUrl();
  if (mode === 'demo') {
    return { mode, apiUrl, data: options.demo(), error: null };
  }
  try {
    const api = await serverApiClient();
    return { mode, apiUrl, data: await options.live(api), error: null };
  } catch (err) {
    return { mode, apiUrl, data: null, error: toLoadError(err) };
  }
}
