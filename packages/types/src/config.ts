/**
 * `.proofgate/config.json` — the small, human-editable configuration surface.
 *
 * FROZEN CONTRACT — milestone 1. Additive changes only.
 */

import type { Severity } from './finding';

export interface ProofGateConfig {
  schemaVersion: 1;
  /** Route path prefixes / patterns that are intentionally public (no auth expected). */
  publicRoutes: string[];
  /** Additional middleware names to treat as authentication guards. */
  authMiddleware: string[];
  /** Additional call expressions (e.g. `mySanitize`) that cancel taint. */
  sanitizerCalls: string[];
  /** Globs (repo-relative POSIX) excluded from analysis. */
  ignore: string[];
  /** Rule ids that are switched off entirely. */
  disabledRules: string[];
  /** Rule id -> forced minimum severity. */
  severityOverrides: Record<string, Severity>;
  /** Bounded context window caps (PRD defaults). */
  maxFiles: number;
  maxDepth: number;
}

export const DEFAULT_CONFIG: Readonly<ProofGateConfig> = {
  schemaVersion: 1,
  publicRoutes: [
    '/health',
    '/healthz',
    '/ready',
    '/status',
    '/metrics',
    '/favicon.ico',
    '/login',
    '/signup',
    '/register',
    '/logout',
    '/auth',
    '/auth/*',
    '/api/auth',
    '/api/auth/*',
    '/public',
    '/public/*',
    '/static',
    '/static/*',
    '/webhooks',
    '/webhooks/*',
  ],
  authMiddleware: [],
  sanitizerCalls: [],
  ignore: ['**/node_modules/**', '**/.next/**', '**/dist/**', '**/build/**', '**/coverage/**'],
  disabledRules: [],
  severityOverrides: {},
  maxFiles: 40,
  maxDepth: 5,
};
