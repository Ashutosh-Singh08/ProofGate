import path from 'node:path';
import { URI } from 'vscode-uri';
import { DiagnosticSeverity } from 'vscode-languageserver';
import { describe, expect, it } from 'vitest';
import type { AttackPathStep, Finding } from '@proofgate/types';
import { diagnosticsByUri, isSuppressed, messageFor, severityFor, toDiagnostic } from '../src/diagnostics';

const ROOT = path.resolve('/tmp/proofgate-fixture');

const ATTACK_PATH: AttackPathStep[] = [
  { step: 1, kind: 'route', label: 'GET /users/:id', detail: 'express route handler', filePath: 'src/app.js', line: 7, symbol: 'handler' },
  { step: 2, kind: 'source', label: 'req.query.id', detail: 'untrusted request data', filePath: 'src/app.js', line: 8 },
  { step: 3, kind: 'call', label: 'runQuery(sql)', detail: 'passes the tainted string on', filePath: 'src/db.js', line: 5, symbol: 'runQuery' },
  { step: 4, kind: 'sink', label: 'db.query(sql)', detail: 'SQL sink', filePath: 'src/db.js', line: 4 },
];

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'CWE-89:src/app.js:handler:abc123',
    ruleId: 'sqli',
    cwe: 'CWE-89',
    title: 'SQL injection through request data',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    status: 'newly_introduced',
    filePath: 'src/app.js',
    startLine: 8,
    endLine: 8,
    symbolName: 'handler',
    astHash: 'abc123',
    attackPath: ATTACK_PATH,
    evidence: ["req.query.id is concatenated into 'SELECT * FROM users WHERE id = '", 'runQuery passes it to db.query'],
    contextTrace: [],
    gateAction: 'BLOCK',
    remediation: 'Use a parameterised query.',
    ...overrides,
  };
}

const lineText = (_filePath: string, line: number): string => `line ${line} of the file`;

describe('severityFor', () => {
  it('maps the gate action onto LSP severities', () => {
    expect(severityFor('BLOCK')).toBe(DiagnosticSeverity.Error);
    expect(severityFor('WARN')).toBe(DiagnosticSeverity.Warning);
    expect(severityFor('PASS')).toBe(DiagnosticSeverity.Information);
  });
});

describe('toDiagnostic', () => {
  it('carries severity, CWE and rule id, and codes the finding id', () => {
    const diagnostic = toDiagnostic(finding(), ROOT, lineText);

    expect(diagnostic.severity).toBe(DiagnosticSeverity.Error);
    expect(diagnostic.code).toBe('CWE-89:src/app.js:handler:abc123');
    expect(diagnostic.source).toBe('proofgate');
    expect(diagnostic.message).toContain('CRITICAL');
    expect(diagnostic.message).toContain('CWE-89');
    expect(diagnostic.message).toContain('rule sqli');
    expect(diagnostic.range).toEqual({ start: { line: 7, character: 0 }, end: { line: 7, character: 'line 8 of the file'.length } });
  });

  it('attaches the located evidence as relatedInformation', () => {
    const diagnostic = toDiagnostic(finding(), ROOT, lineText);
    const related = diagnostic.relatedInformation ?? [];

    expect(related).toHaveLength(4);
    expect(related[0]!.location.uri).toBe(URI.file(path.join(ROOT, 'src', 'app.js')).toString());
    expect(related[0]!.message).toContain('GET /users/:id');
    expect(related[2]!.location.uri).toBe(URI.file(path.join(ROOT, 'src', 'db.js')).toString());
    expect(related[2]!.message).toContain('runQuery(sql)');
    expect(related[3]!.message.startsWith('sink:')).toBe(true);
  });

  it('keeps the data a CodeAction needs to map back to the finding', () => {
    const diagnostic = toDiagnostic(finding(), ROOT, lineText);
    expect(diagnostic.data).toEqual({
      findingId: 'CWE-89:src/app.js:handler:abc123',
      ruleId: 'sqli',
      cwe: 'CWE-89',
      gateAction: 'BLOCK',
      suppressed: false,
    });
  });

  it('shows a suppressed finding as information, with its decision id', () => {
    const suppressed = finding({
      gateAction: 'PASS',
      decisionId: 'dec_1234567890ab',
      evidence: ['suppressed by decision dec_1234567890ab (false_positive): reviewed'],
    });

    expect(isSuppressed(suppressed)).toBe(true);
    const diagnostic = toDiagnostic(suppressed, ROOT, lineText);

    expect(diagnostic.severity).toBe(DiagnosticSeverity.Information);
    expect(diagnostic.message).toContain('suppressed by decision dec_1234567890ab');
    expect(diagnostic.message).toContain('CWE-89');
    expect((diagnostic.data as { suppressed: boolean }).suppressed).toBe(true);
    expect((diagnostic.data as { decisionId?: string }).decisionId).toBe('dec_1234567890ab');
  });

  it('does not call a plain PASS finding suppressed', () => {
    expect(isSuppressed(finding({ gateAction: 'PASS' }))).toBe(false);
    expect(messageFor(finding({ gateAction: 'PASS' }))).not.toContain('suppressed');
  });
});

describe('diagnosticsByUri', () => {
  it('groups by document and orders findings by line', () => {
    const second = finding({ id: 'second', filePath: 'src/db.js', startLine: 4, endLine: 4 });
    const first = finding({ id: 'first', startLine: 2, endLine: 2 });
    const byUri = diagnosticsByUri([second, first], ROOT, lineText);

    expect([...byUri.keys()]).toEqual([
      URI.file(path.join(ROOT, 'src', 'app.js')).toString(),
      URI.file(path.join(ROOT, 'src', 'db.js')).toString(),
    ]);
    expect(byUri.get(URI.file(path.join(ROOT, 'src', 'app.js')).toString())!.map((d) => d.code)).toEqual(['first']);
    expect(byUri.get(URI.file(path.join(ROOT, 'src', 'db.js')).toString())!.map((d) => d.code)).toEqual(['second']);
  });

  it('returns nothing for a clean scan', () => {
    expect(diagnosticsByUri([], ROOT, lineText).size).toBe(0);
  });
});
