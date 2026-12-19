/**
 * Custom LSP methods and payloads for ProofGate.
 *
 * The VS Code client keeps a structural mirror of these types in
 * `packages/vscode-ext/src/protocol.ts`; `@proofgate/lsp` is not a dependency of
 * the extension, so the shapes are duplicated on purpose and must stay in sync.
 */

import type { WorkspaceEdit } from 'vscode-languageserver';
import type { Finding, GateStatus, ScanCounts, VerificationStatus, VerificationStepLog } from '@proofgate/types';

/** `proofgate/gateStatus` — the status-bar payload. */
export const GATE_STATUS_REQUEST = 'proofgate/gateStatus';

/** `proofgate/latestFindings` — findings for the attack-path tree view. */
export const LATEST_FINDINGS_REQUEST = 'proofgate/latestFindings';

/** `proofgate/verifyFix` — Propose & Verify Fix, driven by the CodeAction command. */
export const VERIFY_FIX_REQUEST = 'proofgate/verifyFix';

/** `proofgate/scanWorkspace` — "ProofGate: Scan Workspace". */
export const SCAN_WORKSPACE_REQUEST = 'proofgate/scanWorkspace';

/** `proofgate/verificationProgress` — streamed while the sandbox runs. */
export const VERIFICATION_PROGRESS_NOTIFICATION = 'proofgate/verificationProgress';

/** Command id carried by the CodeAction; the client executes it. */
export const VERIFY_FIX_COMMAND = 'proofgate.verifyFix';

/** Title of the per-finding CodeAction. */
export const PROPOSE_AND_VERIFY_FIX_TITLE = 'Propose & Verify Fix';

/** `source` of every diagnostic this server publishes. */
export const DIAGNOSTIC_SOURCE = 'proofgate';

export interface GateStatusPayload {
  /** `null` until the first scan has completed. */
  gateStatus: GateStatus | null;
  counts: ScanCounts;
  durationMs: number;
  cacheHits: number;
  cacheMisses: number;
  /** False before the first completed scan — the client renders "starting…". */
  scanned: boolean;
  gateReason: string;
}

export interface VerifyFixParams {
  /** Document the CodeAction was invoked on. */
  uri: string;
  /** `Finding.id` — the diagnostic `code`. */
  findingId: string;
}

export interface VerificationProgressPayload {
  findingId: string;
  message: string;
  /** ISO timestamp. */
  at: string;
}

export interface VerifyFixResult {
  status: VerificationStatus;
  summary: string;
  patchDiff: string;
  exploitTestSource: string;
  logs: VerificationStepLog[];
  /** Human sentence for the notification; always honest about what was proven. */
  message: string;
  /**
   * Present **only** when the status is `VERIFIED` or
   * `TYPE_AND_RESCAN_VERIFIED` *and* the patch applies cleanly to the buffer.
   */
  workspaceEdit?: WorkspaceEdit;
}

/** Client settings (`proofgate.*` in the editor, or `initializationOptions`). */
export interface LspSettings {
  /** Debounce before a save triggers a scan. Default 300 ms. */
  debounceMs: number;
  /** LLM provider for patch synthesis. Default `disabled`. */
  provider: 'disabled' | 'ollama' | 'gemini';
  /** Rule ids to run; empty = every enabled rule. */
  enabledRules: string[];
  /** Optional overrides of `.proofgate/config.json`. */
  maxFiles?: number;
  maxDepth?: number;
}

export const DEFAULT_SETTINGS: Readonly<LspSettings> = {
  debounceMs: 300,
  provider: 'disabled',
  enabledRules: [],
};

/** `data` attached to every published diagnostic so CodeActions can map back. */
export interface FindingDiagnosticData {
  findingId: string;
  ruleId: string;
  cwe: string;
  gateAction: Finding['gateAction'];
  suppressed: boolean;
  decisionId?: string;
}
