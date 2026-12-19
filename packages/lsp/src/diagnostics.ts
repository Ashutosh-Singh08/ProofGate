/**
 * Finding → LSP diagnostic mapping.
 *
 * Pure: no connection, no filesystem (the caller supplies a line-text
 * resolver if it wants precise end columns). The diagnostic `code` is the
 * `Finding.id`, so a CodeAction can map the squiggle straight back to the
 * finding without re-deriving anything.
 */

import fs from 'node:fs';
import path from 'node:path';
import { DiagnosticSeverity, type Diagnostic, type DiagnosticRelatedInformation } from 'vscode-languageserver';
import { URI } from 'vscode-uri';
import type { Finding, GateAction } from '@proofgate/types';
import { DIAGNOSTIC_SOURCE, type FindingDiagnosticData } from './protocol';

/** BLOCK -> Error, WARN -> Warning, PASS -> Information. */
export function severityFor(gateAction: GateAction): DiagnosticSeverity {
  switch (gateAction) {
    case 'BLOCK':
      return DiagnosticSeverity.Error;
    case 'WARN':
      return DiagnosticSeverity.Warning;
    default:
      return DiagnosticSeverity.Information;
  }
}

/**
 * A finding is "suppressed" when decision memory turned it into `PASS`.
 * `applyDecisions` sets `gateAction: 'PASS'` **and** a `decisionId`; without the
 * decision the finding simply never gated.
 */
export function isSuppressed(finding: Finding): boolean {
  return finding.gateAction === 'PASS' && typeof finding.decisionId === 'string' && finding.decisionId.length > 0;
}

/** Repo-relative POSIX path -> `file://` URI. */
export function findingUri(rootDir: string, filePath: string): string {
  return URI.file(path.join(path.resolve(rootDir), ...filePath.split('/'))).toString();
}

/** One line of user-facing text: severity, CWE and rule id are all present. */
export function messageFor(finding: Finding): string {
  const head = `${finding.severity} ${finding.title} — ${finding.cwe} (rule ${finding.ruleId})`;
  const suppressed = isSuppressed(finding) ? ` — suppressed by decision ${finding.decisionId}` : '';
  const evidence = finding.evidence.slice(0, 3);
  const tail = evidence.length > 0 ? `\nEvidence: ${evidence.join(' | ')}` : '';
  return `${head}${suppressed}${tail}`;
}

export type LineTextResolver = (filePath: string, line: number) => string | undefined;

/** Disk-backed resolver used when the caller has no buffer to offer. */
export function diskLineResolver(rootDir: string): LineTextResolver {
  const cache = new Map<string, string[] | null>();
  return (filePath, line) => {
    let lines = cache.get(filePath);
    if (lines === undefined) {
      try {
        lines = fs.readFileSync(path.join(path.resolve(rootDir), ...filePath.split('/')), 'utf8').split(/\r?\n/);
      } catch {
        lines = null;
      }
      cache.set(filePath, lines);
    }
    if (!lines) return undefined;
    return lines[line - 1];
  };
}

function rangeFor(resolveLine: LineTextResolver | undefined, filePath: string, line: number) {
  const startLine = Math.max(0, line - 1);
  const text = resolveLine?.(filePath, line);
  return {
    start: { line: startLine, character: 0 },
    end: { line: startLine, character: text === undefined ? 0 : text.length },
  };
}

/**
 * Build the diagnostic for one finding.
 *
 * `relatedInformation` carries the located evidence — the attack-path steps,
 * which are the only evidence that has a file and a line. Free-text evidence
 * strings have no location and are therefore kept in the message instead of
 * being given an invented one.
 */
export function toDiagnostic(
  finding: Finding,
  rootDir: string,
  resolveLine: LineTextResolver = diskLineResolver(rootDir),
): Diagnostic {
  const relatedInformation: DiagnosticRelatedInformation[] = finding.attackPath
    .filter((step) => step.filePath.length > 0 && Number.isFinite(step.line) && step.line > 0)
    .map((step) => ({
      location: {
        uri: findingUri(rootDir, step.filePath),
        range: rangeFor(resolveLine, step.filePath, step.line),
      },
      message: `${step.kind}: ${step.label} — ${step.detail}`,
    }));

  const data: FindingDiagnosticData = {
    findingId: finding.id,
    ruleId: finding.ruleId,
    cwe: finding.cwe,
    gateAction: finding.gateAction,
    suppressed: isSuppressed(finding),
    ...(finding.decisionId ? { decisionId: finding.decisionId } : {}),
  };

  return {
    range: {
      start: { line: Math.max(0, finding.startLine - 1), character: 0 },
      end: {
        line: Math.max(0, finding.endLine - 1),
        character: resolveLine(finding.filePath, finding.endLine)?.length ?? 0,
      },
    },
    severity: severityFor(finding.gateAction),
    code: finding.id,
    source: DIAGNOSTIC_SOURCE,
    message: messageFor(finding),
    relatedInformation,
    data,
  };
}

/** Group diagnostics by document URI, sorted deterministically. */
export function diagnosticsByUri(
  findings: Finding[],
  rootDir: string,
  resolveLine: LineTextResolver = diskLineResolver(rootDir),
): Map<string, Diagnostic[]> {
  const byUri = new Map<string, Diagnostic[]>();
  const sorted = [...findings].sort((a, b) =>
    a.filePath === b.filePath ? a.startLine - b.startLine : a.filePath < b.filePath ? -1 : 1,
  );
  for (const finding of sorted) {
    const uri = findingUri(rootDir, finding.filePath);
    const bucket = byUri.get(uri);
    const diagnostic = toDiagnostic(finding, rootDir, resolveLine);
    if (bucket) bucket.push(diagnostic);
    else byUri.set(uri, [diagnostic]);
  }
  return byUri;
}
