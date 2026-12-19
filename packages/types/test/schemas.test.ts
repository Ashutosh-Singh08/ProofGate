import { describe, expect, it } from 'vitest';
import {
  AdvisoryResultSchema,
  DecisionStoreFileSchema,
  FindingSchema,
  TAINT_RANK,
  joinTaint,
  parseConfig,
  taintLattice,
} from '../src/index';

describe('taint lattice', () => {
  it('orders UNTAINTED < SANITIZED < UNKNOWN < TAINTED', () => {
    expect(TAINT_RANK.UNTAINTED).toBeLessThan(TAINT_RANK.SANITIZED);
    expect(TAINT_RANK.SANITIZED).toBeLessThan(TAINT_RANK.UNKNOWN);
    expect(TAINT_RANK.UNKNOWN).toBeLessThan(TAINT_RANK.TAINTED);
  });

  it('joins to the higher state', () => {
    expect(joinTaint('UNTAINTED', 'TAINTED')).toBe('TAINTED');
    expect(joinTaint('SANITIZED', 'TAINTED')).toBe('TAINTED');
    expect(joinTaint('UNTAINTED', 'SANITIZED')).toBe('SANITIZED');
    expect(joinTaint('UNKNOWN', 'TAINTED')).toBe('TAINTED');
  });

  it('widens towards UNKNOWN instead of looping forever', () => {
    expect(taintLattice.widen('SANITIZED')).toBe('UNKNOWN');
    expect(taintLattice.widen('UNKNOWN')).toBe('UNKNOWN');
    expect(taintLattice.widen('TAINTED')).toBe('TAINTED');
  });
});

describe('AdvisoryResult guard', () => {
  it('accepts the only three allowed fields', () => {
    const ok = AdvisoryResultSchema.safeParse({
      explanation: 'req.params.id reaches db.query via string concatenation',
      escalateToHuman: false,
      confidenceNote: 'deterministic path, no dynamic dispatch',
    });
    expect(ok.success).toBe(true);
  });

  it('rejects a model that tries to suppress a finding', () => {
    const veto = AdvisoryResultSchema.safeParse({
      explanation: 'looks fine to me',
      escalateToHuman: false,
      confidenceNote: 'trust me',
      suppress: true,
    });
    expect(veto.success).toBe(false);
  });

  it('rejects a model that tries to override severity or gate action', () => {
    expect(
      AdvisoryResultSchema.safeParse({
        explanation: 'x',
        escalateToHuman: false,
        confidenceNote: 'y',
        cvssOverride: 0,
      }).success,
    ).toBe(false);
    expect(
      AdvisoryResultSchema.safeParse({
        explanation: 'x',
        escalateToHuman: false,
        confidenceNote: 'y',
        gateAction: 'PASS',
      }).success,
    ).toBe(false);
  });
});

describe('config parsing', () => {
  it('fills defaults and keeps user values', () => {
    const { config, warnings } = parseConfig({ publicRoutes: ['/docs'], maxFiles: 10 });
    expect(warnings).toEqual([]);
    expect(config.publicRoutes).toEqual(['/docs']);
    expect(config.maxFiles).toBe(10);
    expect(config.maxDepth).toBe(5);
  });

  it('falls back to defaults on a broken file instead of crashing', () => {
    const { config, warnings } = parseConfig({ maxFiles: 'lots' });
    expect(warnings.length).toBe(1);
    expect(config.maxFiles).toBe(40);
  });

  it('rejects unknown keys rather than silently accepting them', () => {
    const { warnings } = parseConfig({ suppressEverything: true });
    expect(warnings.length).toBe(1);
  });
});

describe('finding + decision schemas', () => {
  const finding = {
    id: 'CWE-89:src/routes/user.ts:42:abc',
    ruleId: 'sqli',
    cwe: 'CWE-89',
    title: 'SQL injection',
    severity: 'HIGH',
    cvssScore: 8.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    status: 'newly_introduced',
    filePath: 'src/routes/user.ts',
    startLine: 42,
    endLine: 44,
    symbolName: 'GET /api/users/:id',
    astHash: 'a'.repeat(64),
    attackPath: [
      { step: 1, kind: 'route', label: 'GET /api/users/:id', detail: 'unauthenticated', filePath: 'src/routes/user.ts', line: 40 },
      { step: 2, kind: 'sink', label: 'db.query', detail: 'template literal', filePath: 'src/routes/user.ts', line: 42 },
    ],
    evidence: ['req.params.id is interpolated into SQL'],
    contextTrace: [{ filePath: 'src/routes/user.ts', reason: 'changed file', distance: 0, direction: 'seed' }],
    gateAction: 'BLOCK',
    remediation: 'use a parameterised query',
  };

  it('validates a well-formed finding', () => {
    expect(FindingSchema.safeParse(finding).success).toBe(true);
  });

  it('rejects an out-of-range CVSS score', () => {
    expect(FindingSchema.safeParse({ ...finding, cvssScore: 11 }).success).toBe(false);
  });

  it('validates a decision store file', () => {
    const store = {
      schemaVersion: 1,
      decisions: [
        {
          schemaVersion: 1,
          id: 'dec_1',
          ruleCwe: 'CWE-89',
          filePath: 'src/routes/user.ts',
          symbolName: 'GET /api/users/:id',
          astHash: 'b'.repeat(64),
          decisionType: 'accepted_risk',
          rationale: 'internal only',
          decidedBy: 'ashutosh',
          createdAt: new Date().toISOString(),
          expiresAt: null,
          status: 'active',
        },
      ],
    };
    expect(DecisionStoreFileSchema.safeParse(store).success).toBe(true);
  });
});
