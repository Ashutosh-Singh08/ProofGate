import path from 'node:path';
import { DecisionStore, defaultDecisionsPath } from '@proofgate/core';
import type { CliDeps } from '../io';

export interface DecisionsOptions {
  revoke?: string;
  json?: boolean;
}

/** `proofgate decisions [--json]` / `proofgate decisions --revoke <id>`. */
export function runDecisions(deps: CliDeps, options: DecisionsOptions = {}): number {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd);
  const filePath = defaultDecisionsPath(rootDir);
  const store = DecisionStore.open(filePath);

  for (const warning of store.warnings) io.err(`warning: ${warning}`);

  if (options.revoke) {
    if (!store.revoke(options.revoke, `revoked by ${deps.env.USER ?? deps.env.USERNAME ?? 'cli'}`)) {
      io.err(`no decision with id "${options.revoke}"`);
      return 2;
    }
    if (!store.save()) {
      io.err(`could not write ${filePath}`);
      return 2;
    }
    io.out(`Revoked ${options.revoke}; its finding will resurface on the next scan.`);
    return 0;
  }

  const decisions = store.list();
  if (options.json) {
    io.out(JSON.stringify({ schemaVersion: 1, decisions }, null, 2));
    return 0;
  }

  if (decisions.length === 0) {
    io.out('No decisions recorded.');
    return 0;
  }

  io.out(`${decisions.length} decision(s) in ${filePath}`);
  for (const decision of decisions) {
    io.out(
      `${decision.status.padEnd(16)} ${decision.id}  ${decision.decisionType.padEnd(14)} ${decision.ruleCwe}  ${decision.filePath}  (${decision.symbolName})`,
    );
    io.out(`                 rationale: ${decision.rationale}`);
    if (decision.expiresAt) io.out(`                 expires: ${decision.expiresAt}`);
    if (decision.driftReason) io.out(`                 drift: ${decision.driftReason}`);
  }
  return 0;
}
