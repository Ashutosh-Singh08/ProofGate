import fs from 'node:fs';
import path from 'node:path';
import type { ASTSlice, Finding, FixProposal, LLMProvider } from '@proofgate/types';

/**
 * Patch + exploit-test synthesis.
 *
 * The *shape* of the output is fixed by the frozen contract (`FixProposal`);
 * the content comes from the configured provider. With the default
 * `DisabledProvider` the proposal is empty and verification honestly reports
 * `SKIPPED` — there is no pretend auto-patcher.
 */

const DEFAULT_PADDING = 12;

/** Read the vulnerable region (with padding) plus a route hint for the model. */
export function buildAstSlice(rootDir: string, finding: Finding, padding: number = DEFAULT_PADDING): ASTSlice {
  const absolute = path.join(rootDir, ...finding.filePath.split('/'));
  let source = '';
  try {
    source = fs.readFileSync(absolute, 'utf8');
  } catch {
    source = '';
  }

  const lines = source.split(/\r?\n/);
  const start = Math.max(1, finding.startLine - padding);
  const end = Math.min(lines.length, finding.endLine + padding);
  const slice = lines.slice(start - 1, end).join('\n');

  return {
    findingId: finding.id,
    filePath: finding.filePath,
    startLine: start,
    endLine: Math.max(end, start),
    source: slice,
    ...(finding.routeId ? { routePath: routePathFromId(finding.routeId) } : {}),
    context: [
      `rule: ${finding.ruleId} (${finding.cwe})`,
      `title: ${finding.title}`,
      `severity: ${finding.severity} ${finding.cvssScore}`,
      `status: ${finding.status}`,
      ...finding.evidence.slice(0, 6),
    ].join('\n'),
  };
}

/** `src/routes/users.js#GET:/api/users/:id` -> `GET /api/users/:id`. */
export function routePathFromId(routeId: string): string {
  const hash = routeId.indexOf('#');
  if (hash === -1) return routeId;
  const rest = routeId.slice(hash + 1);
  const colon = rest.indexOf(':');
  if (colon === -1) return rest;
  return `${rest.slice(0, colon)} ${rest.slice(colon + 1)}`;
}

/**
 * Strip Markdown fences and normalise line endings for `git apply`.
 *
 * Trailing whitespace is *not* trimmed: in a unified diff a context line for
 * an empty line is a single space, and removing it corrupts the hunk.
 */
export function normalizeDiff(diff: string): string {
  const fenced = /```(?:diff|patch)?\s*\n([\s\S]*?)```/i.exec(diff);
  let body = (fenced ? fenced[1]! : diff).replace(/\r\n/g, '\n');

  // Models often start with a blank line before the `diff --git` header.
  body = body.replace(/^\n+/, '');

  if (body.trim().length === 0) return '';
  if (!body.endsWith('\n')) body += '\n';
  return body;
}

/** Ask the provider for a fix; errors are returned, never thrown. */
export async function synthesizeFix(
  provider: LLMProvider,
  slice: ASTSlice,
  previousErrors: string[] = [],
): Promise<{ proposal?: FixProposal; error?: string }> {
  // The provider contract takes a slice, so retry feedback travels in `context`.
  const enriched: ASTSlice =
    previousErrors.length > 0
      ? {
          ...slice,
          context: `${slice.context ?? ''}\nPrevious attempts failed with:\n${previousErrors.join('\n---\n')}`.trim(),
        }
      : slice;

  try {
    const proposal = await provider.synthesizeFix(enriched);
    return { proposal: { ...proposal, diff: normalizeDiff(proposal.diff) } };
  } catch (error) {
    return { error: (error as Error).message };
  }
}
