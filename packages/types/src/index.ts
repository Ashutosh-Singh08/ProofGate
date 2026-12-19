/**
 * @proofgate/types — single source of truth for every ProofGate package.
 *
 * Frozen in milestone 1 so the local engine, verifier, CLI, server, LSP and
 * web app can be built in parallel without contract drift.
 */

export * from './ir';
export * from './finding';
export * from './decision';
export * from './verification';
export * from './events';
export * from './config';
export * from './analysis';
export * from './schemas';

export const TYPES_SCHEMA_VERSION = 1 as const;
