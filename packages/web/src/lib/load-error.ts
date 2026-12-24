/**
 * The failure a data load ended with, in the shape the state notices render.
 *
 * Shared by the server-side loader (`server-data.ts`) and the browser loaders
 * (`components/*Browser.tsx`), so both report an unreachable API and a missing
 * session the same way.
 */

import { ApiError } from './api';

export interface LoadError {
  code: string;
  message: string;
  status: number;
  /** The API could not be reached at all. */
  unreachable: boolean;
  /** The API is reachable but the caller is not signed in. */
  unauthorized: boolean;
}

export function toLoadError(err: unknown): LoadError {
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
