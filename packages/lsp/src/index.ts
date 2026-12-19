/**
 * @proofgate/lsp — language server (milestone 6).
 *
 * Save-triggered, debounced, single-flight scans; diagnostics from real
 * `@proofgate/core` results; a verified-fix CodeAction wired to
 * `@proofgate/verifier`. Everything except `server.ts`/`bin.ts` is pure and
 * unit-tested.
 */

export const LSP_PACKAGE = '@proofgate/lsp' as const;
export const LSP_VERSION = '0.1.0' as const;

export { buildScanOptions, existingDecisionsPath, runScan } from './analysis-service';
export type { ScanRequest } from './analysis-service';

export {
  buildWorkspaceEdit,
  runVerification,
  APPLYABLE_STATUSES,
} from './bridge';
export type { VerifyBridgeOptions, VerifyBridgeResult } from './bridge';

export { createDebouncer } from './debounce';
export type { Debouncer } from './debounce';

export {
  diagnosticsByUri,
  diskLineResolver,
  findingUri,
  isSuppressed,
  messageFor,
  severityFor,
  toDiagnostic,
} from './diagnostics';
export type { LineTextResolver } from './diagnostics';

export { gateStatusPayload } from './gate-status';

export {
  applyPatchToText,
  applyTextEdits,
  parseUnifiedDiff,
  patchToTextEdits,
  selectFilePatch,
} from './patch';
export type { DiffHunk, DiffLine, FilePatch } from './patch';

export {
  DEFAULT_SETTINGS,
  DIAGNOSTIC_SOURCE,
  GATE_STATUS_REQUEST,
  LATEST_FINDINGS_REQUEST,
  PROPOSE_AND_VERIFY_FIX_TITLE,
  SCAN_WORKSPACE_REQUEST,
  VERIFICATION_PROGRESS_NOTIFICATION,
  VERIFY_FIX_COMMAND,
  VERIFY_FIX_REQUEST,
} from './protocol';
export type {
  FindingDiagnosticData,
  GateStatusPayload,
  LspSettings,
  VerificationProgressPayload,
  VerifyFixParams,
  VerifyFixResult,
} from './protocol';

export { createSingleFlight, SupersededError } from './single-flight';
export type { FlightContext, FlightOutcome, SingleFlight } from './single-flight';

export { startServer } from './server';
export type { ServerDeps, ServerHandle } from './server';
