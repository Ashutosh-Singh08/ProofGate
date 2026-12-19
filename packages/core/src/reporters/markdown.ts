import type { Finding, ScanResult } from '@proofgate/types';

/**
 * PR-comment Markdown.
 *
 * Idempotent by construction: the body starts with a hidden marker (so the bot
 * can find and update its own comment instead of posting a new one) and
 * contains no timestamps or durations, so an unchanged scan produces an
 * unchanged comment.
 */

export const PR_COMMENT_MARKER = '<!-- proofgate:pr-comment -->';

export interface MarkdownOptions {
  /** Maximum number of findings expanded in detail. Default: 10. */
  maxFindings?: number;
  /** Repository name shown in the header, e.g. `acme/api`. */
  repo?: string;
  /** Commit sha the scan ran against. */
  commitSha?: string;
  /** Include scan duration (breaks idempotency; off by default). */
  includeTiming?: boolean;
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

function code(text: string): string {
  return `\`${text.replace(/`/g, "'")}\``;
}

function gateBadge(status: ScanResult['gateStatus']): string {
  switch (status) {
    case 'BLOCK':
      return '🛑 **BLOCK**';
    case 'WARN':
      return '⚠️ **WARN**';
    case 'PASS':
      return '✅ **PASS**';
    default:
      return '❓ **ERROR**';
  }
}

function findingSection(finding: Finding): string {
  const lines: string[] = [];
  lines.push(`#### ${finding.severity} ${finding.cvssScore.toFixed(1)} — ${finding.title}`);
  lines.push('');
  lines.push(
    `- ${code(finding.ruleId)} · ${finding.cwe} · ${code(`${finding.filePath}:${finding.startLine}`)} · gate: **${finding.gateAction}**`,
  );
  lines.push(`- status: \`${finding.status}\`${finding.decisionId ? ` · decision: \`${finding.decisionId}\`` : ''}`);
  lines.push(`- CVSS: \`${finding.cvssVector}\``);
  lines.push('');
  if (finding.attackPath.length > 0) {
    lines.push('Attack path:');
    lines.push('');
    for (const step of finding.attackPath) {
      lines.push(`${step.step}. **${step.kind}** — ${step.label} (${code(`${step.filePath}:${step.line}`)}) — ${step.detail}`);
    }
    lines.push('');
  }
  if (finding.evidence.length > 0) {
    lines.push('Evidence:');
    lines.push('');
    for (const item of finding.evidence) lines.push(`- ${item}`);
    lines.push('');
  }
  lines.push(`Remediation: ${finding.remediation}`);
  lines.push('');
  return lines.join('\n');
}

export function toMarkdown(result: ScanResult, options: MarkdownOptions = {}): string {
  const maxFindings = options.maxFindings ?? 10;
  const gating = result.findings.filter((finding) => finding.gateAction !== 'PASS');
  const suppressed = result.findings.filter((finding) => finding.gateAction === 'PASS' && finding.decisionId);

  const out: string[] = [];
  out.push(PR_COMMENT_MARKER);
  out.push(`## ProofGate security gate — ${gateBadge(result.gateStatus)}`);
  out.push('');
  out.push(`> ${result.gateReason}`);
  out.push('');

  const meta: string[] = [`mode: \`${result.mode}\``, `${result.filesRead}/${result.filesTotal} files in context`, `${result.routesScanned} route(s) analysed`];
  if (options.repo) meta.unshift(`repo: \`${options.repo}\``);
  if (options.commitSha) meta.push(`commit: \`${options.commitSha}\``);
  if (options.includeTiming) meta.push(`${result.durationMs} ms`);
  out.push(meta.join(' · '));
  out.push('');
  out.push(`| Gate | Count |\n| --- | --- |\n| 🛑 block | ${result.counts.block} |\n| ⚠️ warn | ${result.counts.warn} |\n| ✅ pass | ${result.counts.pass} |`);
  out.push('');

  if (gating.length === 0) {
    out.push('No blocking or warning findings in the analysed context.');
    out.push('');
  } else {
    out.push('| # | Gate | Severity | Rule | Location | Title |');
    out.push('| --- | --- | --- | --- | --- | --- |');
    gating.forEach((finding, index) => {
      out.push(
        `| ${index + 1} | ${finding.gateAction} | ${finding.severity} ${finding.cvssScore.toFixed(1)} | ${code(finding.ruleId)} | ${code(
          `${finding.filePath}:${finding.startLine}`,
        )} | ${escapeCell(finding.title)} |`,
      );
    });
    out.push('');

    const shown = gating.slice(0, maxFindings);
    for (const finding of shown) {
      out.push(findingSection(finding));
    }
    if (gating.length > shown.length) {
      out.push(`_…and ${gating.length - shown.length} more finding(s) not expanded here; see the SARIF report or the dashboard._`);
      out.push('');
    }
  }

  if (suppressed.length > 0) {
    out.push('<details><summary>Suppressed by recorded decisions</summary>');
    out.push('');
    for (const finding of suppressed) {
      out.push(`- ${code(finding.ruleId)} ${code(`${finding.filePath}:${finding.startLine}`)} — decision \`${finding.decisionId}\``);
    }
    out.push('');
    out.push('</details>');
    out.push('');
  }

  if (result.warnings.length > 0) {
    out.push('<details><summary>Scanner warnings</summary>');
    out.push('');
    for (const warning of result.warnings) out.push(`- ${warning}`);
    out.push('');
    out.push('</details>');
    out.push('');
  }

  out.push('---');
  out.push(
    'Suppressions are AST-hashed: `npx proofgate decide <finding-id> --type accepted_risk --rationale "…"` keeps working while the code stays structurally identical and suspends itself when the code changes.',
  );

  return `${out.join('\n')}\n`;
}
