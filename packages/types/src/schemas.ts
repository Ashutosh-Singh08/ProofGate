/**
 * Runtime (zod) twins of the frozen contracts.
 *
 * The TypeScript types prevent misuse at compile time; these schemas catch
 * malformed data at runtime (LLM output, JSON on disk, webhook payloads).
 */

import { z } from 'zod';
import { DEFAULT_CONFIG, type ProofGateConfig } from './config';

/* ------------------------------------------------------------------ ir */

export const TaintStateSchema = z.enum(['UNTAINTED', 'SANITIZED', 'UNKNOWN', 'TAINTED']);

export const SinkTypeSchema = z.enum([
  'SQL',
  'NOSQL',
  'CMD',
  'HTTP',
  'FS',
  'REDIRECT',
  'EVAL',
  'TEMPLATE',
  'DESERIALIZE',
]);

/* -------------------------------------------------------------- finding */

export const SeveritySchema = z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
export const GateActionSchema = z.enum(['BLOCK', 'WARN', 'PASS']);
export const GateStatusSchema = z.enum(['BLOCK', 'WARN', 'PASS', 'ERROR']);
export const FindingStatusSchema = z.enum([
  'newly_introduced',
  'pre_existing_relevant',
  'pre_existing_unrelated',
  'needs_human_review',
]);

export const AttackPathStepSchema = z.object({
  step: z.number().int().positive(),
  kind: z.enum(['source', 'route', 'guard', 'call', 'sanitizer', 'sink']),
  label: z.string(),
  detail: z.string(),
  filePath: z.string(),
  line: z.number().int().nonnegative(),
  symbol: z.string().optional(),
});

export const ContextItemSchema = z.object({
  filePath: z.string(),
  reason: z.string(),
  distance: z.number().int().nonnegative(),
  direction: z.enum(['seed', 'up', 'down']),
});

export const FindingSchema = z.object({
  id: z.string().min(1),
  ruleId: z.string().min(1),
  cwe: z.string().min(1),
  title: z.string().min(1),
  severity: SeveritySchema,
  cvssScore: z.number().min(0).max(10),
  cvssVector: z.string().min(1),
  status: FindingStatusSchema,
  filePath: z.string().min(1),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
  symbolName: z.string(),
  astHash: z.string(),
  attackPath: z.array(AttackPathStepSchema),
  evidence: z.array(z.string()),
  contextTrace: z.array(ContextItemSchema),
  gateAction: GateActionSchema,
  sinkType: SinkTypeSchema.optional(),
  routeId: z.string().optional(),
  remediation: z.string(),
  decisionId: z.string().optional(),
});

/* ------------------------------------------------------------- decision */

export const DecisionTypeSchema = z.enum(['suppress', 'false_positive', 'accepted_risk', 'fixed']);
export const DriftStatusSchema = z.enum(['active', 'suspended_drift', 'expired', 'revoked']);

export const DecisionRecordSchema = z.object({
  schemaVersion: z.literal(1),
  id: z.string().min(1),
  ruleCwe: z.string().min(1),
  filePath: z.string().min(1),
  symbolName: z.string(),
  astHash: z.string(),
  decisionType: DecisionTypeSchema,
  rationale: z.string(),
  decidedBy: z.string(),
  createdAt: z.string(),
  expiresAt: z.string().nullable(),
  status: DriftStatusSchema,
  driftReason: z.string().optional(),
});

export const DecisionStoreFileSchema = z.object({
  schemaVersion: z.literal(1),
  decisions: z.array(DecisionRecordSchema),
});

/* --------------------------------------------------------- verification */

export const VerificationStatusSchema = z.enum([
  'VERIFIED',
  'TYPE_AND_RESCAN_VERIFIED',
  'REJECTED',
  'FAILED_TO_REPRODUCE',
  'SKIPPED',
  'ERROR',
]);

/**
 * `.strict()` is the runtime half of the "AI can never veto" guarantee:
 * a model that returns `{"suppress": true}` is rejected outright.
 */
export const AdvisoryResultSchema = z
  .object({
    explanation: z.string().max(4000),
    escalateToHuman: z.boolean(),
    confidenceNote: z.string().max(500),
  })
  .strict();

export const FixProposalSchema = z
  .object({
    diff: z.string().max(200_000),
    rationale: z.string().max(4000),
    exploitTest: z.string().max(200_000),
    confidence: z.enum(['high', 'medium', 'low']),
  })
  .strict();

export const ASTSliceSchema = z.object({
  findingId: z.string(),
  filePath: z.string(),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
  source: z.string(),
  routePath: z.string().optional(),
  context: z.string().optional(),
});

export const RepoConfigSuggestionSchema = z
  .object({
    authMiddleware: z.array(z.string()),
    sanitizerCalls: z.array(z.string()),
    notes: z.array(z.string()),
  })
  .strict();

export const VerificationResultSchema = z.object({
  findingId: z.string(),
  status: VerificationStatusSchema,
  exploitTestSource: z.string(),
  patchDiff: z.string(),
  attempts: z.number().int().nonnegative(),
  logs: z.array(
    z.object({
      step: z.enum([
        'prepare',
        'exploit-before',
        'apply-patch',
        'typecheck',
        'tests',
        'exploit-after',
        'rescan',
        'cleanup',
      ]),
      ok: z.boolean(),
      output: z.string(),
      durationMs: z.number().nonnegative(),
    }),
  ),
  durationMs: z.number().nonnegative(),
  summary: z.string(),
});

/* ---------------------------------------------------------------- config */

export const ProofGateConfigSchema = z
  .object({
    schemaVersion: z.literal(1).default(1),
    publicRoutes: z.array(z.string()).default(DEFAULT_CONFIG.publicRoutes),
    authMiddleware: z.array(z.string()).default([]),
    sanitizerCalls: z.array(z.string()).default([]),
    ignore: z.array(z.string()).default(DEFAULT_CONFIG.ignore),
    disabledRules: z.array(z.string()).default([]),
    severityOverrides: z.record(z.string(), SeveritySchema).default({}),
    maxFiles: z.number().int().positive().max(500).default(DEFAULT_CONFIG.maxFiles),
    maxDepth: z.number().int().positive().max(20).default(DEFAULT_CONFIG.maxDepth),
  })
  .strict();

/** Parse configuration, falling back to defaults on any problem. */
export function parseConfig(raw: unknown): { config: ProofGateConfig; warnings: string[] } {
  const warnings: string[] = [];
  const parsed = ProofGateConfigSchema.safeParse(raw ?? {});
  if (parsed.success) {
    return { config: parsed.data as ProofGateConfig, warnings };
  }
  const loose = ProofGateConfigSchema.safeParse({});
  warnings.push(
    `invalid .proofgate/config.json, using defaults: ${parsed.error.issues
      .slice(0, 3)
      .map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`)
      .join('; ')}`,
  );
  return { config: loose.data as ProofGateConfig, warnings };
}

/* ---------------------------------------------------------------- events */

export const SSEPhaseSchema = z.enum(['queued', 'scanning', 'exploit', 'patch', 'verify', 'done', 'error']);

export const SSEProgressEventSchema = z.object({
  scanId: z.string(),
  findingId: z.string().optional(),
  phase: SSEPhaseSchema,
  progress: z.number().min(0).max(100),
  message: z.string(),
  ts: z.string(),
});

export const WebhookPayloadSchema = z
  .object({
    action: z.string(),
    installation: z.object({ id: z.number() }).optional(),
    repository: z
      .object({
        id: z.number(),
        full_name: z.string(),
        default_branch: z.string().optional(),
        private: z.boolean().optional(),
      })
      .passthrough(),
    pull_request: z
      .object({
        number: z.number(),
        head: z.object({ sha: z.string(), ref: z.string() }).passthrough(),
        base: z.object({ sha: z.string(), ref: z.string() }).passthrough(),
        state: z.string(),
      })
      .passthrough()
      .optional(),
    sender: z.object({ id: z.number(), login: z.string() }).passthrough().optional(),
  })
  .passthrough();

export const PRScanJobSchema = z.object({
  repoId: z.string(),
  repoFullName: z.string(),
  installationId: z.number(),
  prNumber: z.number().int().positive(),
  commitSha: z.string().min(7),
  baseSha: z.string().min(7),
  headRef: z.string(),
  baseRef: z.string(),
  scanId: z.string(),
});

export const OutboxEventSchema = z.object({
  id: z.union([z.number(), z.string()]).optional(),
  aggregateId: z.string(),
  eventType: z.enum(['pr_comment', 'check_run', 'sarif_upload', 'decision_sync']),
  payload: z.unknown(),
  status: z.enum(['pending', 'processing', 'done', 'dead']),
  attempts: z.number().int().nonnegative(),
  nextRetryAt: z.string(),
  lastError: z.string().nullable(),
  createdAt: z.string(),
});
