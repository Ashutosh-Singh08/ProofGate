/**
 * @proofgate/verifier — sandbox + bounded advisory AI (milestone 5).
 *
 * Pieces: environment sanitiser, ephemeral git-worktree sandbox, LLM providers
 * (disabled / Ollama / Gemini), veto-proof advisory triage, patch + exploit
 * test synthesis and the `FAIL -> PATCH -> PASS` loop.
 */

export const VERIFIER_PACKAGE = '@proofgate/verifier' as const;
export const VERIFIER_VERSION = '0.1.0' as const;

export {
  BASE_ENV_ALLOWLIST,
  DEFAULT_TIMEOUT_MS,
  PLATFORM_ENV_ALLOWLIST,
  killTree,
  runCommand,
  sanitizeEnv,
} from './sandbox/env-sanitizer';
export type { RunCommandOptions, SanitizeEnvOptions } from './sandbox/env-sanitizer';

export { WORKTREE_TTL_MS, WorktreeSandbox } from './sandbox/worktree-sandbox';
export type { WorktreeSandboxOptions } from './sandbox/worktree-sandbox';

export {
  CONTAINER_PRISTINE,
  CONTAINER_SCRATCH,
  DEFAULT_SANDBOX_IMAGE,
  DOCKER_SANDBOX_TTL_MS,
  DockerSandbox,
  SANDBOX_ID_LABEL,
  SANDBOX_LABEL,
  containerEnv,
} from './sandbox/docker-sandbox';
export type { DepsInfo, DepsState, DockerSandboxHandle, DockerSandboxOptions } from './sandbox/docker-sandbox';

export {
  ADVISORY_FALLBACK,
  DEFAULT_LLM_TIMEOUT_MS,
  DisabledProvider,
  EMPTY_FIX,
  GeminiProvider,
  LLMError,
  OllamaProvider,
  createProvider,
  explainPrompt,
  fixPrompt,
  parseJsonObject,
  profilePrompt,
  validateAdvisory,
  validateFix,
  validateRepoProfile,
} from './ai/llm-provider';
export type { GeminiOptions, OllamaOptions, ProviderKind, ProviderOptions } from './ai/llm-provider';

export { VETO_FIELDS, VetoAttemptError, assertNoVetoFields, parseAdvisory, triageFinding } from './ai/advisory-triage';
export type { TriageOptions, TriageOutcome } from './ai/advisory-triage';

export { buildAstSlice, normalizeDiff, routePathFromId, synthesizeFix } from './synth/patch-synthesizer';

export { DEFAULT_MAX_RETRIES, EXPLOIT_DIR, EXPLOIT_FILE, fingerprint, looksLikeInfrastructureFailure, verifyFinding } from './verify-loop';
export type { VerifyOptions } from './verify-loop';
