import { execFileSync } from 'node:child_process';
import path from 'node:path';
import type { ContextItem, FileIR, ScanMode } from '@proofgate/types';
import { toPosix } from '../util/paths';

export interface ChangedFilesResult {
  files: string[];
  warnings: string[];
  /** True when git was unavailable and the caller should fall back to a full scan. */
  degraded: boolean;
}

function runGit(rootDir: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd: rootDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 32 * 1024 * 1024,
  });
}

/**
 * Which files changed, according to git.
 *
 * staged -> `git diff --cached --name-only`
 * range  -> `git diff <base>...<head> --name-only`
 * full   -> nothing (every file is a seed)
 *
 * A missing `.git`, a broken repo or an empty diff never throws: the caller
 * degrades to a full scan instead.
 */
export function getChangedFiles(options: {
  rootDir: string;
  mode: ScanMode;
  baseRef?: string;
  headRef?: string;
}): ChangedFilesResult {
  const warnings: string[] = [];
  if (options.mode === 'full') return { files: [], warnings, degraded: false };

  // Note: `rootDir` may be a sub-directory of the repository (monorepo package,
  // fixture), so we do not require a `.git` entry inside it — git itself tells
  // us whether we are inside a work tree.
  const args =
    options.mode === 'staged'
      ? ['diff', '--cached', '--name-only']
      : ['diff', `${options.baseRef ?? 'HEAD~1'}...${options.headRef ?? 'HEAD'}`, '--name-only'];

  try {
    const output = runGit(options.rootDir, args);

    // `git diff --name-only` reports paths relative to the repository root,
    // which is not necessarily the directory being analysed (monorepos,
    // fixtures, sub-packages). Re-base them onto `rootDir`.
    let prefix = '';
    try {
      const toplevel = runGit(options.rootDir, ['rev-parse', '--show-toplevel']).trim();
      prefix = toPosix(path.relative(toplevel, path.resolve(options.rootDir)));
    } catch {
      prefix = '';
    }

    const files = output
      .split(/\r?\n/)
      .map((line) => toPosix(line.trim()))
      .filter((line) => line.length > 0)
      .map((line) => {
        if (prefix === '' || prefix === '.') return line;
        return line.startsWith(`${prefix}/`) ? line.slice(prefix.length + 1) : null;
      })
      .filter((line): line is string => line !== null);

    if (files.length === 0) {
      warnings.push('no changed files detected by git; nothing to analyse');
    }
    return { files, warnings, degraded: false };
  } catch (error) {
    warnings.push(`git failed (${(error as Error).message.split('\n')[0]}); falling back to a full scan`);
    return { files: [], warnings, degraded: true };
  }
}

export interface ContextPlan {
  inContext: Set<string>;
  trace: ContextItem[];
  warnings: string[];
}

export interface PlanOptions {
  fileIRs: FileIR[];
  changedFiles: string[];
  maxFiles: number;
  maxDepth: number;
}

/**
 * Bounded bidirectional BFS over the import graph.
 *
 * Up   — who imports the changed file (routes and middleware live there).
 * Down — what the changed file imports (database helpers, sinks live there).
 *
 * The window is capped at `maxFiles`; every included file carries a reason so
 * the dashboard and the CLI can explain the context budget.
 */
export function planContext(options: PlanOptions): ContextPlan {
  const { fileIRs, changedFiles, maxFiles, maxDepth } = options;
  const known = new Set(fileIRs.map((fileIR) => fileIR.filePath));
  const warnings: string[] = [];
  const trace: ContextItem[] = [];
  const inContext = new Set<string>();

  const forward = new Map<string, string[]>();
  const reverse = new Map<string, string[]>();
  for (const fileIR of fileIRs) {
    const targets = fileIR.imports
      .map((edge) => edge.resolvedFilePath)
      .filter((target): target is string => target !== null && known.has(target));
    forward.set(fileIR.filePath, targets);
    for (const target of targets) {
      const list = reverse.get(target) ?? [];
      list.push(fileIR.filePath);
      reverse.set(target, list);
    }
  }

  const seeds = changedFiles.filter((file) => known.has(file));
  if (changedFiles.length > 0 && seeds.length === 0) {
    warnings.push('changed files are not part of the analysed source set; scanning everything');
    for (const fileIR of fileIRs) {
      inContext.add(fileIR.filePath);
      trace.push({ filePath: fileIR.filePath, reason: 'full scan fallback', distance: 0, direction: 'seed' });
    }
    return { inContext, trace, warnings };
  }

  if (seeds.length === 0) {
    for (const fileIR of fileIRs) {
      inContext.add(fileIR.filePath);
      trace.push({ filePath: fileIR.filePath, reason: 'full scan', distance: 0, direction: 'seed' });
    }
    return { inContext, trace, warnings };
  }

  interface QueueItem {
    file: string;
    distance: number;
    direction: 'seed' | 'up' | 'down';
    reason: string;
  }

  const queue: QueueItem[] = seeds.map((file) => ({
    file,
    distance: 0,
    direction: 'seed',
    reason: 'changed file',
  }));

  let truncated = false;

  while (queue.length > 0) {
    const item = queue.shift()!;
    if (inContext.has(item.file)) continue;
    if (inContext.size >= maxFiles) {
      truncated = true;
      continue;
    }

    inContext.add(item.file);
    trace.push({
      filePath: item.file,
      reason: item.reason,
      distance: item.distance,
      direction: item.direction,
    });

    if (item.distance >= maxDepth) continue;

    for (const importer of reverse.get(item.file) ?? []) {
      queue.push({
        file: importer,
        distance: item.distance + 1,
        direction: 'up',
        reason: `imports ${item.file}`,
      });
    }
    for (const dependency of forward.get(item.file) ?? []) {
      queue.push({
        file: dependency,
        distance: item.distance + 1,
        direction: 'down',
        reason: `imported by ${item.file}`,
      });
    }
  }

  if (truncated) {
    warnings.push(`context window capped at ${maxFiles} files; some related files were not analysed`);
  }

  return { inContext, trace, warnings };
}
