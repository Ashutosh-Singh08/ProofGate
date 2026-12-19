import fs from 'node:fs';
import path from 'node:path';
import { DecisionStore, defaultDecisionsPath, parseDecisions } from '@proofgate/core';
import type { CliDeps } from '../io';

export interface PullDecisionsOptions {
  from?: string;
  dryRun?: boolean;
  json?: boolean;
  timeoutMs?: number;
}

export interface PullResult {
  exitCode: number;
  added: number;
  updated: number;
  total: number;
}

async function readSource(deps: CliDeps, source: string, timeoutMs: number): Promise<{ raw: string; label: string }> {
  if (/^https?:\/\//i.test(source)) {
    const response = await fetch(source, { signal: AbortSignal.timeout(timeoutMs) });
    if (!response.ok) throw new Error(`${source} responded ${response.status}`);
    return { raw: await response.text(), label: source };
  }

  const filePath = path.resolve(deps.cwd, source);
  if (!fs.existsSync(filePath)) throw new Error(`no such file: ${filePath}`);
  return { raw: fs.readFileSync(filePath, 'utf8'), label: filePath };
}

/**
 * Merge decisions from a file or an HTTP endpoint into `.proofgate/decisions.json`.
 *
 * The hosted sync (GitHub auth, server API) arrives with the server in
 * milestone 7; this command covers the offline/portable path today.
 */
export async function runPullDecisions(deps: CliDeps, options: PullDecisionsOptions = {}): Promise<PullResult> {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd);
  const source = options.from ?? deps.env.PROOFGATE_DECISIONS_URL;

  if (!source) {
    io.err('no decision source: pass --from <file|url> (or set PROOFGATE_DECISIONS_URL).');
    io.err('The hosted decision API ships with the server in milestone 7.');
    return { exitCode: 2, added: 0, updated: 0, total: 0 };
  }

  let raw: string;
  let label: string;
  try {
    ({ raw, label } = await readSource(deps, source, options.timeoutMs ?? 10_000));
  } catch (error) {
    io.err(`could not read decisions from ${source}: ${(error as Error).message}`);
    return { exitCode: 2, added: 0, updated: 0, total: 0 };
  }

  const parsed = parseDecisions(raw, label);
  for (const warning of parsed.warnings) io.err(`warning: ${warning}`);
  if (parsed.warnings.length > 0 && parsed.file.decisions.length === 0) {
    io.err('nothing imported.');
    return { exitCode: 2, added: 0, updated: 0, total: 0 };
  }

  const store = DecisionStore.open(defaultDecisionsPath(rootDir));
  for (const warning of store.warnings) io.err(`warning: ${warning}`);

  const { added, updated } = store.importRecords(parsed.file.decisions);
  const total = store.list().length;

  if (options.dryRun) {
    io.out(`Would add ${added} and update ${updated} decision(s); store would hold ${total}.`);
    return { exitCode: 0, added, updated, total };
  }

  if (!store.save()) {
    for (const warning of store.warnings) io.err(`warning: ${warning}`);
    io.err(`could not write ${defaultDecisionsPath(rootDir)}`);
    return { exitCode: 2, added, updated, total };
  }

  if (options.json) {
    io.out(JSON.stringify({ source: label, added, updated, total }, null, 2));
  } else {
    io.out(`Imported decisions from ${label}: ${added} added, ${updated} updated, ${total} total.`);
  }

  return { exitCode: 0, added, updated, total };
}
