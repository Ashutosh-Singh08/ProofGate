/**
 * The scan used by the language server.
 *
 * Two hard rules are enforced here:
 *
 * 1. **Never write into the user's repository.** The AST cache is disabled
 *    (`cacheDir: null`) and decision memory is read from a throw-away copy in
 *    the OS temp directory. `analyze()` has no read-only decision mode —
 *    `applyDecisions()` persists drift/expiry status flips through
 *    `DecisionStore.save()` — so pointing `decisionsPath` at the real file
 *    could rewrite it. Pointing it at a copy keeps the semantics (suppressed
 *    findings stay suppressed) while all writes land outside the workspace.
 *    The trade-off is honest: drift flips are *not* recorded back into the
 *    repository's `decisions.json`.
 * 2. **Cancellation is cooperative.** `analyze()` is synchronous; the engine
 *    reports phase boundaries through `onProgress`, and throwing from there
 *    aborts the scan before any write happens.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyze, loadConfig } from '@proofgate/core';
import type { ScanMode, ScanOptions, ScanResult } from '@proofgate/types';
import { SupersededError, type FlightContext } from './single-flight';
import type { LspSettings } from './protocol';

export interface ScanRequest {
  rootDir: string;
  mode?: ScanMode;
  /** Overrides of the settings below (used by tests and by the manual command). */
  settings?: Partial<LspSettings>;
}

/** Absolute path of `.proofgate/decisions.json` when the workspace actually has one. */
export function existingDecisionsPath(rootDir: string): string | null {
  const candidate = path.join(path.resolve(rootDir), '.proofgate', 'decisions.json');
  try {
    return fs.statSync(candidate).isFile() ? candidate : null;
  } catch {
    return null;
  }
}

/** The `analyze()` options for a scan, before the temporary decisions copy exists. */
export function buildScanOptions(rootDir: string, settings: Partial<LspSettings> = {}): ScanOptions {
  const loaded = loadConfig(rootDir);
  const onlyRules = (settings.enabledRules ?? []).map((rule) => rule.trim()).filter((rule) => rule.length > 0);

  return {
    rootDir: path.resolve(rootDir),
    mode: 'full',
    // No AST cache: a cache would create `.proofgate/cache.json` in the repo.
    cacheDir: null,
    // Filled in by `runScan` (copy of the workspace decisions, or `null`).
    decisionsPath: null,
    // `maxFiles`/`maxDepth` come from `.proofgate/config.json`; settings can override.
    maxFiles: settings.maxFiles ?? loaded.config.maxFiles,
    maxDepth: settings.maxDepth ?? loaded.config.maxDepth,
    ...(onlyRules.length > 0 ? { onlyRules } : {}),
  };
}

/**
 * Run one scan.
 *
 * @param token  single-flight context; the scan aborts with
 *               {@link SupersededError} as soon as it is superseded.
 */
export function runScan(
  request: ScanRequest,
  token?: FlightContext,
  onProgress?: (line: string) => void,
): ScanResult {
  const options = buildScanOptions(request.rootDir, request.settings ?? {});
  if (request.mode) options.mode = request.mode;

  const source = existingDecisionsPath(options.rootDir);
  let tempDir: string | null = null;

  try {
    if (source) {
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-lsp-decisions-'));
      const target = path.join(tempDir, 'decisions.json');
      fs.copyFileSync(source, target);
      options.decisionsPath = target;
    }

    options.onProgress = (line: string): void => {
      if (token?.cancelled) throw new SupersededError();
      onProgress?.(line);
    };

    return analyze(options);
  } finally {
    if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
  }
}
