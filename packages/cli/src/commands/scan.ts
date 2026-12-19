import fs from 'node:fs';
import path from 'node:path';
import { analyze, toMarkdown, toSarifJson } from '@proofgate/core';
import type { Finding, ScanMode, ScanResult } from '@proofgate/types';
import { renderText } from '../render';
import type { CliDeps } from '../io';

export interface ScanCommandOptions {
  staged?: boolean;
  full?: boolean;
  range?: boolean;
  base?: string;
  head?: string;
  rules?: string;
  maxFiles?: number;
  maxDepth?: number;
  noCache?: boolean;
  noDecisions?: boolean;
  json?: boolean;
  sarif?: string;
  prComment?: boolean;
  prCommentFile?: string;
  verbose?: boolean;
  failOn?: 'block' | 'warn' | 'never';
  quiet?: boolean;
}

export interface ScanCommandResult {
  exitCode: number;
  result: ScanResult;
}

function resolveMode(options: ScanCommandOptions): { mode: ScanMode; baseRef?: string; headRef?: string } {
  if (options.range) return { mode: 'range', baseRef: options.base ?? 'HEAD~1', headRef: options.head ?? 'HEAD' };
  if (options.staged) return { mode: 'staged' };
  return { mode: 'full' };
}

function gateExitCode(result: ScanResult, failOn: 'block' | 'warn' | 'never'): number {
  if (failOn === 'never') return 0;
  if (result.gateStatus === 'BLOCK') return 1;
  if (failOn === 'warn' && result.gateStatus === 'WARN') return 1;
  return 0;
}

/** Findings the gate considers blocking, in report order. */
export function blockingFindings(result: ScanResult): Finding[] {
  return result.findings.filter((finding) => finding.gateAction === 'BLOCK');
}

export function runScan(deps: CliDeps, options: ScanCommandOptions): ScanCommandResult {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd);
  const { mode, baseRef, headRef } = resolveMode(options);
  const failOn = options.failOn ?? 'block';

  if (!fs.existsSync(rootDir)) {
    io.err(`not a directory: ${rootDir}`);
    return { exitCode: 2, result: null as unknown as ScanResult };
  }

  const result = analyze({
    rootDir,
    mode,
    baseRef,
    headRef,
    onlyRules: options.rules ? options.rules.split(',').map((rule) => rule.trim()).filter(Boolean) : undefined,
    maxFiles: options.maxFiles,
    maxDepth: options.maxDepth,
    cacheDir: options.noCache ? null : undefined,
    decisionsPath: options.noDecisions ? null : undefined,
  });

  if (options.sarif) {
    const target = path.resolve(cwd, options.sarif);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, toSarifJson(result), 'utf8');
    if (!options.quiet) io.out(`SARIF written to ${target}`);
  }

  if (options.prComment || options.prCommentFile) {
    const markdown = toMarkdown(result);
    if (options.prCommentFile) {
      const target = path.resolve(cwd, options.prCommentFile);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, markdown, 'utf8');
      if (!options.quiet) io.out(`PR comment written to ${target}`);
    } else {
      io.out(markdown);
    }
  }

  if (options.json) {
    io.out(JSON.stringify(result, null, 2));
  } else if (!options.prComment && !options.quiet) {
    io.out(renderText(result, { verbose: Boolean(options.verbose) }));
  } else if (options.quiet && !options.prComment) {
    io.out(`${result.gateStatus}: ${result.gateReason}`);
  }

  return { exitCode: gateExitCode(result, failOn), result };
}
