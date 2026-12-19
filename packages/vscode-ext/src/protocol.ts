/**
 * Structural mirror of the payloads `@proofgate/lsp` sends.
 *
 * The extension deliberately does **not** depend on `@proofgate/lsp` or
 * `@proofgate/types`: it talks to the server over JSON-RPC, so only the wire
 * shape matters. Keep this file in sync with `packages/lsp/src/protocol.ts`.
 */

export const GATE_STATUS_REQUEST = 'proofgate/gateStatus';
export const LATEST_FINDINGS_REQUEST = 'proofgate/latestFindings';
export const VERIFY_FIX_REQUEST = 'proofgate/verifyFix';
export const SCAN_WORKSPACE_REQUEST = 'proofgate/scanWorkspace';
export const VERIFICATION_PROGRESS_NOTIFICATION = 'proofgate/verificationProgress';

export const VERIFY_FIX_COMMAND = 'proofgate.verifyFix';

export type GateAction = 'BLOCK' | 'WARN' | 'PASS';
export type GateStatus = 'BLOCK' | 'WARN' | 'PASS' | 'ERROR';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type AttackPathStepKind = 'source' | 'route' | 'guard' | 'call' | 'sanitizer' | 'sink';

export interface ScanCounts {
  block: number;
  warn: number;
  pass: number;
}

export interface GateStatusPayload {
  gateStatus: GateStatus | null;
  counts: ScanCounts;
  durationMs: number;
  cacheHits: number;
  cacheMisses: number;
  scanned: boolean;
  gateReason: string;
}

export interface AttackPathStepDto {
  step: number;
  kind: AttackPathStepKind;
  label: string;
  detail: string;
  filePath: string;
  line: number;
  symbol?: string;
}

export interface FindingDto {
  id: string;
  ruleId: string;
  cwe: string;
  title: string;
  severity: Severity;
  status: string;
  filePath: string;
  startLine: number;
  endLine: number;
  symbolName: string;
  attackPath: AttackPathStepDto[];
  evidence: string[];
  gateAction: GateAction;
  routeId?: string;
  decisionId?: string;
  remediation: string;
}

export interface Position {
  line: number;
  character: number;
}

export interface RawTextEdit {
  range: { start: Position; end: Position };
  newText: string;
}

/** LSP `WorkspaceEdit` as it arrives over the wire. */
export interface RawWorkspaceEdit {
  changes?: Record<string, RawTextEdit[]>;
}

export interface VerificationStepLog {
  step: string;
  ok: boolean;
  output: string;
  durationMs: number;
}

export interface VerifyFixParams {
  uri: string;
  findingId: string;
}

export interface VerifyFixResult {
  status: string;
  summary: string;
  patchDiff: string;
  exploitTestSource: string;
  logs: VerificationStepLog[];
  message: string;
  workspaceEdit?: RawWorkspaceEdit;
}

export interface VerificationProgressPayload {
  findingId: string;
  message: string;
  at: string;
}

export interface ProofGateSettings {
  debounceMs: number;
  provider: 'disabled' | 'ollama' | 'gemini';
  enabledRules: string[];
}
