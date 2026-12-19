import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { DecisionRecord, Finding } from '@proofgate/types';
import { analyze } from '../src/index';
import { applyDecisions, DecisionStore, loadDecisions } from '../src/memory/decision-store';
import { exists, makeRepo, readJson, removeRepo, VULNERABLE_APP, writeFile, writeFiles } from './tmp';

const created: string[] = [];
function repo(files: Record<string, string> = VULNERABLE_APP): string {
  const dir = makeRepo(files);
  created.push(dir);
  return dir;
}

afterEach(() => {
  while (created.length > 0) removeRepo(created.pop()!);
});

function decisionsFile(root: string): string {
  return path.join(root, '.proofgate', 'decisions.json');
}

function firstSqli(result: ReturnType<typeof analyze>): Finding {
  const finding = result.findings.find((candidate) => candidate.ruleId === 'sqli');
  if (!finding) throw new Error('fixture produced no sqli finding');
  return finding;
}

function writeDecision(root: string, finding: Finding, overrides: Partial<DecisionRecord> = {}): DecisionRecord {
  const record: DecisionRecord = {
    schemaVersion: 1,
    id: 'dec_test_0001',
    ruleCwe: finding.cwe,
    filePath: finding.filePath,
    symbolName: finding.symbolName,
    astHash: finding.astHash,
    decisionType: 'accepted_risk',
    rationale: 'test fixture only',
    decidedBy: 'vitest',
    createdAt: '2026-01-01T00:00:00.000Z',
    expiresAt: null,
    status: 'active',
    ...overrides,
  };
  fs.mkdirSync(path.dirname(decisionsFile(root)), { recursive: true });
  fs.writeFileSync(decisionsFile(root), JSON.stringify({ schemaVersion: 1, decisions: [record] }, null, 2), 'utf8');
  return record;
}

describe('decision memory', () => {
  it('suppresses a finding whose structure still matches the decision', () => {
    const root = repo();
    const baseline = analyze({ rootDir: root, mode: 'full' });
    const finding = firstSqli(baseline);
    expect(finding.gateAction).toBe('BLOCK');

    writeDecision(root, finding);
    const result = analyze({ rootDir: root, mode: 'full' });

    const suppressed = result.findings.find((candidate) => candidate.ruleId === 'sqli')!;
    expect(suppressed.gateAction).toBe('PASS');
    expect(suppressed.decisionId).toBe('dec_test_0001');
    expect(suppressed.evidence.join(' ')).toContain('suppressed by decision');
    expect(result.decisionSummary).toEqual({ suppressed: 1, drifted: 0, resurfaced: 0 });
    expect(result.counts.block).toBe(baseline.counts.block - 1);
  });

  it('keeps a decision alive across pure reformatting', () => {
    const root = repo();
    const finding = firstSqli(analyze({ rootDir: root, mode: 'full' }));
    writeDecision(root, finding);

    // Comments, blank lines and a shifted line number must not invalidate it.
    const db = fs.readFileSync(path.join(root, 'src', 'db.js'), 'utf8');
    writeFile(root, 'src/db.js', `// reformatted\n\n${db.split('\n').join('\n\n')}`);

    const result = analyze({ rootDir: root, mode: 'full' });
    const suppressed = result.findings.find((candidate) => candidate.ruleId === 'sqli')!;
    expect(suppressed.gateAction).toBe('PASS');
    expect(result.decisionSummary?.drifted).toBe(0);
  });

  it('suspends a decision and resurfaces the finding when the code changes', () => {
    const root = repo();
    const finding = firstSqli(analyze({ rootDir: root, mode: 'full' }));
    writeDecision(root, finding);

    // Structurally different helper: the query is now built in a new variable.
    writeFile(
      root,
      'src/db.js',
      [
        'const db = { query(sql) { return sql; } };',
        '',
        'function runQuery(sql) {',
        '  const statement = sql;',
        '  return db.query(statement);',
        '}',
        '',
        'module.exports = { runQuery };',
        '',
      ].join('\n'),
    );

    const result = analyze({ rootDir: root, mode: 'full' });
    const resurfaced = result.findings.find((candidate) => candidate.ruleId === 'sqli')!;
    expect(resurfaced.gateAction).toBe('BLOCK');
    expect(resurfaced.decisionId).toBe('dec_test_0001');
    expect(resurfaced.evidence.join(' ')).toContain('suspended');
    expect(result.decisionSummary?.drifted).toBe(1);
    expect(result.warnings.join(' ')).toContain('suspended');

    const stored = readJson(root, '.proofgate/decisions.json') as { decisions: DecisionRecord[] };
    expect(stored.decisions[0]!.status).toBe('suspended_drift');
    expect(stored.decisions[0]!.driftReason).toContain('structure changed');
  });

  it('reactivates a suspended decision when the code returns to the reviewed shape', () => {
    const root = repo();
    const finding = firstSqli(analyze({ rootDir: root, mode: 'full' }));
    writeDecision(root, finding, { status: 'suspended_drift', driftReason: 'drifted earlier' });

    const result = analyze({ rootDir: root, mode: 'full' });
    const suppressed = result.findings.find((candidate) => candidate.ruleId === 'sqli')!;
    expect(suppressed.gateAction).toBe('PASS');

    const stored = readJson(root, '.proofgate/decisions.json') as { decisions: DecisionRecord[] };
    expect(stored.decisions[0]!.status).toBe('active');
  });

  it('resurfaces a finding whose decision expired', () => {
    const root = repo();
    const finding = firstSqli(analyze({ rootDir: root, mode: 'full' }));
    writeDecision(root, finding, { expiresAt: '2020-01-01T00:00:00.000Z' });

    const result = analyze({ rootDir: root, mode: 'full' });
    const resurfaced = result.findings.find((candidate) => candidate.ruleId === 'sqli')!;
    expect(resurfaced.gateAction).toBe('BLOCK');
    expect(result.decisionSummary?.resurfaced).toBe(1);

    const stored = readJson(root, '.proofgate/decisions.json') as { decisions: DecisionRecord[] };
    expect(stored.decisions[0]!.status).toBe('expired');
  });

  it('resurfaces a revoked decision and a decision that claimed a fix', () => {
    const root = repo();
    const finding = firstSqli(analyze({ rootDir: root, mode: 'full' }));

    writeDecision(root, finding, { status: 'revoked', driftReason: 'no longer accepted' });
    const revoked = analyze({ rootDir: root, mode: 'full' });
    expect(revoked.findings.find((candidate) => candidate.ruleId === 'sqli')!.gateAction).toBe('BLOCK');

    writeDecision(root, finding, { decisionType: 'fixed' });
    const fixed = analyze({ rootDir: root, mode: 'full' });
    const still = fixed.findings.find((candidate) => candidate.ruleId === 'sqli')!;
    expect(still.gateAction).toBe('BLOCK');
    expect(still.evidence.join(' ')).toContain('still produced');
  });

  it('reports everything when the decision file is corrupt', () => {
    const root = repo();
    const baseline = analyze({ rootDir: root, mode: 'full' });
    fs.mkdirSync(path.dirname(decisionsFile(root)), { recursive: true });
    fs.writeFileSync(decisionsFile(root), '{"schemaVersion":1,"decisions":', 'utf8');

    const result = analyze({ rootDir: root, mode: 'full' });
    expect(result.warnings.join(' ')).toContain('not valid JSON');
    expect(result.findings.map((finding) => finding.id)).toEqual(baseline.findings.map((finding) => finding.id));
    expect(result.decisionSummary).toEqual({ suppressed: 0, drifted: 0, resurfaced: 0 });
  });

  it('rejects a decision file that does not match the schema', () => {
    const root = repo();
    fs.mkdirSync(path.dirname(decisionsFile(root)), { recursive: true });
    fs.writeFileSync(
      decisionsFile(root),
      JSON.stringify({ schemaVersion: 1, decisions: [{ ruleCwe: 'CWE-89', status: 'maybe' }] }),
      'utf8',
    );

    const loaded = loadDecisions(decisionsFile(root));
    expect(loaded.file.decisions).toEqual([]);
    expect(loaded.warnings.join(' ')).toContain('does not match the decision schema');
  });

  it('can be disabled with decisionsPath: null', () => {
    const root = repo();
    const finding = firstSqli(analyze({ rootDir: root, mode: 'full' }));
    writeDecision(root, finding);

    const result = analyze({ rootDir: root, mode: 'full', decisionsPath: null });
    expect(result.findings.find((candidate) => candidate.ruleId === 'sqli')!.gateAction).toBe('BLOCK');
    expect(exists(root, '.proofgate/decisions.json')).toBe(true);
  });
});

describe('DecisionStore', () => {
  it('adds, lists, revokes and saves atomically', () => {
    const root = repo();
    const store = DecisionStore.open(decisionsFile(root));

    const created1 = store.add({
      ruleCwe: 'CWE-89',
      filePath: 'src/app.js',
      symbolName: 'handler',
      astHash: 'abc123',
      decisionType: 'false_positive',
      rationale: 'not reachable',
      decidedBy: 'cli',
    });
    expect(created1.status).toBe('active');
    expect(store.list()).toHaveLength(1);
    expect(store.save()).toBe(true);

    const reopened = DecisionStore.open(decisionsFile(root));
    expect(reopened.list()).toHaveLength(1);
    expect(reopened.revoke(created1.id, 'reverted')).toBe(true);
    expect(reopened.save()).toBe(true);
    expect(DecisionStore.open(decisionsFile(root)).list()[0]!.status).toBe('revoked');
  });

  it('supersedes an older decision for the same code', () => {
    const store = DecisionStore.open(null);
    const base = {
      ruleCwe: 'CWE-89',
      filePath: 'src/app.js',
      symbolName: 'handler',
      astHash: 'abc123',
      decidedBy: 'cli',
    };
    store.add({ ...base, decisionType: 'suppress', rationale: 'first' });
    store.add({ ...base, decisionType: 'accepted_risk', rationale: 'second' });

    const decisions = store.list();
    expect(decisions).toHaveLength(1);
    expect(decisions[0]!.rationale).toBe('second');
  });

  it('matches a finding by structure, and reports drift by location', () => {
    const finding = {
      id: 'CWE-89:abcdef',
      ruleId: 'sqli',
      cwe: 'CWE-89',
      title: 'x',
      severity: 'CRITICAL',
      cvssScore: 9,
      cvssVector: 'v',
      status: 'pre_existing_relevant',
      filePath: 'src/app.js',
      startLine: 5,
      endLine: 5,
      symbolName: 'handler',
      astHash: 'hash-new',
      attackPath: [],
      evidence: [],
      contextTrace: [],
      gateAction: 'BLOCK',
      remediation: '',
    } as Finding;

    const store = DecisionStore.open(null);
    store.add({
      ruleCwe: 'CWE-89',
      filePath: 'src/app.js',
      symbolName: 'handler',
      astHash: 'hash-old',
      decisionType: 'suppress',
      rationale: 'reviewed',
      decidedBy: 'cli',
    });

    const drifted = store.match(finding)!;
    expect(drifted.drifted).toBe(true);

    const exact = DecisionStore.open(null);
    exact.add({
      ruleCwe: 'CWE-89',
      filePath: 'src/app.js',
      symbolName: 'handler',
      astHash: 'hash-new',
      decisionType: 'suppress',
      rationale: 'reviewed',
      decidedBy: 'cli',
    });
    expect(exact.match(finding)!.drifted).toBe(false);

    const applied = applyDecisions([finding], exact, { persist: false });
    expect(applied.findings[0]!.gateAction).toBe('PASS');
    expect(applied.suppressed).toHaveLength(1);
  });
});
