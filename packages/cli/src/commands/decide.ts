import path from 'node:path';
import { analyze, DecisionStore, defaultDecisionsPath } from '@proofgate/core';
import type { DecisionRecord, DecisionType, Finding } from '@proofgate/types';
import type { CliDeps } from '../io';

const DECISION_TYPES: DecisionType[] = ['suppress', 'false_positive', 'accepted_risk', 'fixed'];

export interface DecideOptions {
  type?: string;
  rationale?: string;
  expires?: string;
  by?: string;
  json?: boolean;
}

export interface DecideResult {
  exitCode: number;
  decision?: DecisionRecord;
  finding?: Finding;
}

/** `2026-12-31`, `in 90d`, `in 6h`, or `never`. Returns an ISO timestamp or null. */
export function parseExpiry(value: string | undefined, now: Date): { at: string | null; error?: string } {
  if (!value || value === 'never') return { at: null };

  const relative = /^in\s+(\d+)\s*([dhw])$/i.exec(value.trim());
  if (relative) {
    const amount = Number(relative[1]);
    const unit = relative[2]!.toLowerCase();
    const ms = unit === 'h' ? 3_600_000 : unit === 'd' ? 86_400_000 : 604_800_000;
    return { at: new Date(now.getTime() + amount * ms).toISOString() };
  }

  const absolute = new Date(value);
  if (Number.isNaN(absolute.getTime())) {
    return { at: null, error: `could not understand --expires "${value}" (use 2026-12-31, "in 90d" or "never")` };
  }
  return { at: absolute.toISOString() };
}

function defaultAuthor(deps: CliDeps): string {
  return deps.env.PROOFGATE_USER || deps.env.USERNAME || deps.env.USER || 'cli';
}

/** Find a finding by id or unique id prefix in a scan result. */
export function findFinding(findings: Finding[], id: string): { finding?: Finding; ambiguous?: Finding[] } {
  const exact = findings.find((finding) => finding.id === id);
  if (exact) return { finding: exact };
  const matches = findings.filter((finding) => finding.id.endsWith(`:${id}`) || finding.id.includes(id));
  if (matches.length === 1) return { finding: matches[0] };
  return { ambiguous: matches };
}

export function runDecide(deps: CliDeps, id: string, options: DecideOptions = {}): DecideResult {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd);

  const type = (options.type ?? 'accepted_risk') as DecisionType;
  if (!DECISION_TYPES.includes(type)) {
    io.err(`--type must be one of: ${DECISION_TYPES.join(', ')}`);
    return { exitCode: 2 };
  }

  const rationale = options.rationale?.trim();
  if (!rationale) {
    io.err('--rationale is required: a suppression without a reason is a future incident');
    return { exitCode: 2 };
  }

  const expiry = parseExpiry(options.expires, deps.now());
  if (expiry.error) {
    io.err(expiry.error);
    return { exitCode: 2 };
  }

  const scan = analyze({ rootDir, mode: 'full' });
  const { finding, ambiguous } = findFinding(scan.findings, id);
  if (!finding) {
    if (ambiguous && ambiguous.length > 1) {
      io.err(`"${id}" matches ${ambiguous.length} findings; use the full id:`);
      for (const candidate of ambiguous.slice(0, 10)) io.err(`  ${candidate.id}  ${candidate.filePath}:${candidate.startLine}`);
      return { exitCode: 2 };
    }
    io.err(`no finding with id "${id}" in this repository (run \`proofgate scan --full\` to list ids)`);
    return { exitCode: 2 };
  }

  const store = DecisionStore.open(defaultDecisionsPath(rootDir));
  for (const warning of store.warnings) io.err(`warning: ${warning}`);

  const decision = store.add({
    ruleCwe: finding.cwe,
    filePath: finding.filePath,
    symbolName: finding.symbolName,
    astHash: finding.astHash,
    decisionType: type,
    rationale,
    decidedBy: options.by?.trim() || defaultAuthor(deps),
    expiresAt: expiry.at,
    createdAt: deps.now().toISOString(),
  });

  if (!store.save()) {
    for (const warning of store.warnings) io.err(`warning: ${warning}`);
    io.err(`could not write ${defaultDecisionsPath(rootDir)}`);
    return { exitCode: 2, decision };
  }

  if (options.json) {
    io.out(JSON.stringify(decision, null, 2));
  } else {
    io.out(`Recorded ${decision.decisionType} decision ${decision.id}`);
    io.out(`  finding   ${finding.id} (${finding.title})`);
    io.out(`  location  ${finding.filePath}:${finding.startLine} — ${finding.symbolName}`);
    io.out(`  astHash   ${decision.astHash}`);
    io.out(`  expires   ${decision.expiresAt ?? 'never'}`);
    io.out('');
    io.out('The decision stays in force while the code stays structurally identical;');
    io.out('change the structure and it suspends itself and the finding resurfaces.');
  }

  return { exitCode: 0, decision, finding };
}
