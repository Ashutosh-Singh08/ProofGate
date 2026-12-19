import type { Finding, ScanResult } from '@proofgate/types';
import type { CliIO } from './io';

function severityCell(finding: Finding): string {
  return `${finding.severity} ${finding.cvssScore.toFixed(1)}`;
}

/** Human-readable scan output. Deterministic: no timestamps, no randomness. */
export function renderText(result: ScanResult, options: { verbose: boolean }): string {
  const lines: string[] = [];

  lines.push(`ProofGate gate: ${result.gateStatus} — ${result.gateReason}`);
  lines.push(
    `${result.findings.length} finding(s): ${result.counts.block} blocking, ${result.counts.warn} warning(s), ${result.counts.pass} passing`,
  );
  lines.push('');

  if (result.findings.length === 0) {
    lines.push('No findings in the analysed context.');
  }

  for (const finding of result.findings) {
    lines.push(
      `${finding.gateAction.padEnd(5)} ${severityCell(finding).padEnd(13)} ${finding.cwe.padEnd(9)} ${finding.title}`,
    );
    lines.push(`      ${finding.filePath}:${finding.startLine}  [${finding.ruleId}]  status=${finding.status}`);
    if (finding.decisionId) lines.push(`      decision: ${finding.decisionId}`);

    if (options.verbose) {
      for (const step of finding.attackPath) {
        lines.push(`      ${step.step}. [${step.kind}] ${step.label} — ${step.detail} (${step.filePath}:${step.line})`);
      }
      for (const item of finding.evidence) lines.push(`      - ${item}`);
      lines.push(`      fix: ${finding.remediation}`);
    } else if (finding.gateAction !== 'PASS') {
      lines.push(`      fix: ${finding.remediation}`);
    }
    lines.push('');
  }

  if (result.warnings.length > 0) {
    lines.push('Warnings:');
    for (const warning of result.warnings) lines.push(`  - ${warning}`);
    lines.push('');
  }

  const decisionSummary = result.decisionSummary;
  lines.push(
    [
      `mode=${result.mode}`,
      `${result.filesRead}/${result.filesTotal} files`,
      `${result.routesScanned} route(s)`,
      `${result.durationMs} ms`,
      `cache ${result.cacheHits} hit / ${result.cacheMisses} miss`,
      decisionSummary
        ? `decisions ${decisionSummary.suppressed} suppressed / ${decisionSummary.drifted} drifted / ${decisionSummary.resurfaced} resurfaced`
        : 'decisions off',
    ].join(' · '),
  );

  return lines.join('\n');
}

export function printResult(io: CliIO, result: ScanResult, verbose: boolean): void {
  io.out(renderText(result, { verbose }));
}
