/**
 * Sandbox verification + bounded advisory AI contracts.
 *
 * IMPORTANT (deliberate design): `AdvisoryResult` contains ONLY
 * `{ explanation, escalateToHuman, confidenceNote }`. There is no `suppress`
 * field and no `cvssOverride` field, so an LLM physically cannot talk the gate
 * out of a finding or change its severity. The AI advises; the deterministic
 * engine + real test runs decide.
 *
 * FROZEN CONTRACT — milestone 1. Additive changes only.
 */

export type VerificationStatus =
  | 'VERIFIED' // exploit failed before patch, typecheck+tests+exploit+rescan clean after
  | 'TYPE_AND_RESCAN_VERIFIED' // honest weaker label: types + rescan clean, tests could not run
  | 'REJECTED' // patch broke compilation or tests
  | 'FAILED_TO_REPRODUCE' // exploit test did not fail before the patch
  | 'SKIPPED' // no sandbox / disabled
  | 'ERROR'; // infrastructure failure

export interface VerificationStepLog {
  step: 'prepare' | 'exploit-before' | 'apply-patch' | 'typecheck' | 'tests' | 'exploit-after' | 'rescan' | 'cleanup';
  ok: boolean;
  output: string;
  durationMs: number;
}

export interface VerificationResult {
  findingId: string;
  status: VerificationStatus;
  /** The generated exploit test that must FAIL before and PASS after. */
  exploitTestSource: string;
  /** Unified diff of the accepted patch (empty when rejected). */
  patchDiff: string;
  attempts: number;
  logs: VerificationStepLog[];
  durationMs: number;
  /** Human readable, always honest about what was and was not proven. */
  summary: string;
}

/* --------------------------------------------------------------- sandbox */

export interface ExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
}

export interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

export interface SandboxPrepareOptions {
  rootDir: string;
  /** Apply the currently staged diff into the sandbox. */
  applyStagedDiff: boolean;
  /** Reuse `node_modules` via a read-only junction/symlink. */
  linkNodeModules: boolean;
  /** Keep the sandbox directory after `destroy` (debugging). */
  keep?: boolean;
}

export interface SandboxHandle {
  id: string;
  rootDir: string;
  /** Repo-relative path of `node_modules` inside the sandbox, when linked. */
  nodeModulesLinked: boolean;
}

export interface SandboxRunner {
  readonly kind: 'worktree' | 'docker';
  prepare(options: SandboxPrepareOptions): Promise<SandboxHandle>;
  exec(handle: SandboxHandle, command: string, args: string[], options?: ExecOptions): Promise<ExecResult>;
  destroy(handle: SandboxHandle): Promise<void>;
  /** Whether this runner can be used on the current machine right now. */
  available(): Promise<{ ok: boolean; reason?: string }>;
}

/* -------------------------------------------------------------------- AI */

export interface ASTSlice {
  findingId: string;
  filePath: string;
  startLine: number;
  endLine: number;
  source: string;
  /** Route path when the slice belongs to a route handler. */
  routePath?: string;
  /** Extra read-only context (guard names, neighbouring code). */
  context?: string;
}

/**
 * The ONLY shape an LLM may return for triage.
 * No `suppress`, no `cvssOverride`, no `gateAction` — by construction.
 */
export interface AdvisoryResult {
  explanation: string;
  escalateToHuman: boolean;
  confidenceNote: string;
}

/** Compile-time guarantee that no veto fields can sneak into AdvisoryResult. */
type ForbiddenAdvisoryFields = 'suppress' | 'cvssOverride' | 'gateAction' | 'severity';
export type AdvisoryResultHasNoVeto = Exclude<keyof AdvisoryResult, ForbiddenAdvisoryFields> extends never
  ? true
  : never;

export interface FixProposal {
  /** Unified diff of the candidate fix. Empty string means "no idea". */
  diff: string;
  rationale: string;
  /** Generated exploit test (supertest/vitest) proving the bug. */
  exploitTest: string;
  confidence: 'high' | 'medium' | 'low';
}

export interface RepoConfigSuggestion {
  authMiddleware: string[];
  sanitizerCalls: string[];
  notes: string[];
}

export interface LLMProvider {
  readonly name: string;
  explainFinding(slice: ASTSlice): Promise<AdvisoryResult>;
  synthesizeFix(slice: ASTSlice): Promise<FixProposal>;
  profileRepo(files: Array<{ filePath: string; source: string }>): Promise<RepoConfigSuggestion>;
}
