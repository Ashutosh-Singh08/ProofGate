import { AdvisoryResultSchema, type AdvisoryResult, type ASTSlice, type LLMProvider } from '@proofgate/types';
import { ADVISORY_FALLBACK, DEFAULT_LLM_TIMEOUT_MS, LLMError } from './llm-provider';

/**
 * Advisory triage: the one place an LLM is allowed to speak about a finding.
 *
 * The guard is structural, not behavioural:
 *
 * 1. `AdvisoryResultSchema` is `.strict()` — any extra key is a rejection.
 * 2. {@link assertNoVetoFields} additionally rejects the veto vocabulary by
 *    name, so the failure message is explicit (and an auditor can grep for it).
 *
 * A model can therefore only ever add an explanation, a confidence note and an
 * escalation request. It cannot suppress a finding, change its severity or
 * change the gate action — those fields do not exist on the wire.
 */

export const VETO_FIELDS = ['suppress', 'suppressed', 'cvssOverride', 'gateAction', 'severity', 'status', 'decision', 'ignore'] as const;

export class VetoAttemptError extends Error {
  constructor(readonly fields: string[]) {
    super(`model attempted to use veto field(s): ${fields.join(', ')}`);
    this.name = 'VetoAttemptError';
  }
}

/** Throw when `raw` contains any field that could influence the gate. */
export function assertNoVetoFields(raw: unknown): void {
  if (typeof raw !== 'object' || raw === null) return;
  const found = VETO_FIELDS.filter((field) => field in (raw as Record<string, unknown>));
  if (found.length > 0) throw new VetoAttemptError([...found]);
}

export interface TriageOptions {
  timeoutMs?: number;
}

/** Validate raw model output into an `AdvisoryResult`, veto-proof. */
export function parseAdvisory(raw: unknown): AdvisoryResult {
  assertNoVetoFields(raw);
  const parsed = AdvisoryResultSchema.safeParse(raw);
  if (!parsed.success) {
    throw new LLMError(`advisory rejected by schema: ${parsed.error.issues.map((issue) => issue.message).join('; ')}`);
  }
  return parsed.data as AdvisoryResult;
}

export interface TriageOutcome {
  advisory: AdvisoryResult;
  /** `provider` when the model answered, `fallback` when it could not. */
  source: 'provider' | 'fallback';
  /** Why the fallback was used, when it was. */
  error?: string;
  /** True when the model tried to use a veto field. */
  vetoAttempt: boolean;
}

/**
 * Ask the provider to explain a finding.
 *
 * Never throws and never blocks: provider errors, timeouts, schema violations
 * and veto attempts all degrade to the deterministic fallback advisory, which
 * escalates to a human.
 */
export async function triageFinding(provider: LLMProvider, slice: ASTSlice, options: TriageOptions = {}): Promise<TriageOutcome> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_LLM_TIMEOUT_MS;

  let timer: NodeJS.Timeout | undefined;
  try {
    const answer = await Promise.race([
      provider.explainFinding(slice),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new LLMError(`advisory request timed out after ${timeoutMs}ms`)), timeoutMs);
      }),
    ]);

    // Re-validate even the provider's own return value: an implementation bug
    // must not become a gate influence.
    return { advisory: parseAdvisory(answer), source: 'provider', vetoAttempt: false };
  } catch (error) {
    return {
      advisory: { ...ADVISORY_FALLBACK, confidenceNote: `${ADVISORY_FALLBACK.confidenceNote} (${(error as Error).message})` },
      source: 'fallback',
      error: (error as Error).message,
      vetoAttempt: error instanceof VetoAttemptError,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
