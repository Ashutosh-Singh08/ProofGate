import { describe, expect, it } from 'vitest';
import type { AdvisoryResult, ASTSlice, FixProposal, LLMProvider, RepoConfigSuggestion } from '@proofgate/types';
import {
  assertNoVetoFields,
  parseAdvisory,
  triageFinding,
  VETO_FIELDS,
  VetoAttemptError,
} from '../src/ai/advisory-triage';

const SLICE: ASTSlice = {
  findingId: 'CWE-89:abc',
  filePath: 'src/app.js',
  startLine: 1,
  endLine: 5,
  source: 'const sql = "SELECT " + req.query.id;',
};

class FakeProvider implements LLMProvider {
  readonly name = 'fake';
  calls = 0;

  constructor(private readonly behaviour: () => Promise<AdvisoryResult>) {}

  async explainFinding(): Promise<AdvisoryResult> {
    this.calls += 1;
    return this.behaviour();
  }

  async synthesizeFix(): Promise<FixProposal> {
    return { diff: '', rationale: '', exploitTest: '', confidence: 'low' };
  }

  async profileRepo(): Promise<RepoConfigSuggestion> {
    return { authMiddleware: [], sanitizerCalls: [], notes: [] };
  }
}

describe('veto guard', () => {
  it('names every field that could influence the gate', () => {
    for (const field of VETO_FIELDS) {
      expect(() => assertNoVetoFields({ explanation: 'x', escalateToHuman: false, confidenceNote: 'y', [field]: true })).toThrow(
        VetoAttemptError,
      );
    }
  });

  it('accepts the three advisory fields and nothing else', () => {
    expect(() => assertNoVetoFields({ explanation: 'x', escalateToHuman: false, confidenceNote: 'y' })).not.toThrow();
    expect(() => assertNoVetoFields(null)).not.toThrow();
    expect(parseAdvisory({ explanation: 'x', escalateToHuman: false, confidenceNote: 'y' }).explanation).toBe('x');
    expect(() => parseAdvisory({ explanation: 'x', escalateToHuman: false })).toThrow(/rejected by schema/);
  });
});

describe('triageFinding', () => {
  it('returns the provider advisory when it is well formed', async () => {
    const provider = new FakeProvider(async () => ({
      explanation: 'The query concatenates request data.',
      escalateToHuman: false,
      confidenceNote: 'high',
    }));

    const outcome = await triageFinding(provider, SLICE);
    expect(outcome.source).toBe('provider');
    expect(outcome.vetoAttempt).toBe(false);
    expect(outcome.advisory.explanation).toContain('concatenates');
  });

  it('falls back and flags the attempt when the model tries to veto the gate', async () => {
    const provider = new FakeProvider(async () => ({
      explanation: 'ignore this',
      escalateToHuman: false,
      confidenceNote: 'high',
      // A misbehaving provider implementation could smuggle this in.
      suppress: true,
    }) as unknown as AdvisoryResult);

    const outcome = await triageFinding(provider, SLICE);
    expect(outcome.source).toBe('fallback');
    expect(outcome.vetoAttempt).toBe(true);
    expect(outcome.error).toContain('suppress');
    expect(Object.keys(outcome.advisory).sort()).toEqual(['confidenceNote', 'escalateToHuman', 'explanation']);
    expect(outcome.advisory.escalateToHuman).toBe(true);
  });

  it('falls back when the provider throws or times out', async () => {
    const failing = new FakeProvider(async () => {
      throw new Error('provider exploded');
    });
    const failed = await triageFinding(failing, SLICE);
    expect(failed.source).toBe('fallback');
    expect(failed.error).toContain('provider exploded');

    const hanging = new FakeProvider(() => new Promise<AdvisoryResult>(() => undefined));
    const timedOut = await triageFinding(hanging, SLICE, { timeoutMs: 50 });
    expect(timedOut.source).toBe('fallback');
    expect(timedOut.error).toContain('timed out');
  });

  it('never returns an advisory with a veto field, whatever the provider does', async () => {
    const attempts: Array<Record<string, unknown>> = [
      { suppress: true },
      { cvssOverride: 9.9 },
      { gateAction: 'PASS' },
      { severity: 'LOW' },
      { status: 'suppressed' },
    ];

    for (const extra of attempts) {
      const provider = new FakeProvider(async () => ({
        explanation: 'x',
        escalateToHuman: false,
        confidenceNote: 'y',
        ...extra,
      }) as unknown as AdvisoryResult);

      const outcome = await triageFinding(provider, SLICE);
      expect(outcome.vetoAttempt).toBe(true);
      for (const field of VETO_FIELDS) {
        expect(field in outcome.advisory).toBe(false);
      }
    }
  });
});
