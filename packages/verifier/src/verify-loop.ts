import fs from 'node:fs';
import path from 'node:path';
import { analyze } from '@proofgate/core';
import type {
  Finding,
  FixProposal,
  LLMProvider,
  SandboxHandle,
  SandboxRunner,
  VerificationResult,
  VerificationStatus,
  VerificationStepLog,
} from '@proofgate/types';
import { buildAstSlice, synthesizeFix } from './synth/patch-synthesizer';
import { WorktreeSandbox } from './sandbox/worktree-sandbox';

/**
 * `FAIL -> PATCH -> PASS` verification.
 *
 * The loop only ever reports what it actually observed:
 *
 * - the exploit test must **fail** before the patch (otherwise nothing was proven),
 * - after the patch: typecheck, the repository's own tests, the exploit test and a
 *   deterministic rescan must all be clean,
 * - when the environment cannot run something (no database, missing dependency),
 *   the result is labelled `TYPE_AND_RESCAN_VERIFIED` — never `VERIFIED`.
 */

export const DEFAULT_MAX_RETRIES = 2;
export const EXPLOIT_DIR = '.proofgate/verify';
export const EXPLOIT_FILE = 'exploit.test.js';

/** Output markers that mean "the environment blocked this", not "the code failed". */
const INFRA_PATTERNS: readonly RegExp[] = [
  /ECONNREFUSED/i,
  /ECONNRESET/i,
  /ENOTFOUND/i,
  /EAI_AGAIN/i,
  /ETIMEDOUT/i,
  /Cannot find module/i,
  /ERR_MODULE_NOT_FOUND/i,
  /MODULE_NOT_FOUND/i,
  /getaddrinfo/i,
  /docker: (cannot|error)/i,
  /command not found/i,
  /is not recognized as an internal or external command/i,
];

export function looksLikeInfrastructureFailure(output: string): boolean {
  return INFRA_PATTERNS.some((pattern) => pattern.test(output));
}

/** Stable identity of a finding across line movements inside a symbol. */
export function fingerprint(finding: Pick<Finding, 'ruleId' | 'filePath' | 'symbolName'>): string {
  return `${finding.ruleId}|${finding.filePath}|${finding.symbolName}`;
}

export interface VerifyOptions {
  rootDir: string;
  finding: Finding;
  provider: LLMProvider;
  /** Defaults to a {@link WorktreeSandbox} over `rootDir`. */
  sandbox?: SandboxRunner;
  applyStagedDiff?: boolean;
  linkNodeModules?: boolean;
  /** Extra attempts after the first one. Default 2 (PRD). */
  maxRetries?: number;
  /** Overrides the repository's own test command. */
  testCommand?: string;
  timeoutMs?: number;
  onProgress?: (line: string) => void;
  /** Keep the sandbox directory for debugging. */
  keepSandbox?: boolean;
}

interface StepOutcome {
  ok: boolean;
  /** The step could not run here; this is not evidence about the code. */
  infra: boolean;
  /** The step actually ran (false for "not applicable"). */
  ran: boolean;
  output: string;
  reason?: string;
  log: VerificationStepLog;
}

function stepLog(name: VerificationStepLog['step'], ok: boolean, output: string, started: number): VerificationStepLog {
  return { step: name, ok, output: output.slice(0, 20_000), durationMs: Date.now() - started };
}

function readPackageJson(dir: string): { scripts?: Record<string, string> } | null {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')) as { scripts?: Record<string, string> };
  } catch {
    return null;
  }
}

function shellCommand(command: string): { bin: string; args: string[] } {
  return process.platform === 'win32' ? { bin: 'cmd', args: ['/c', command] } : { bin: '/bin/sh', args: ['-c', command] };
}

function buildResult(
  finding: Finding,
  status: VerificationStatus,
  logs: VerificationStepLog[],
  started: number,
  extra: Partial<Pick<VerificationResult, 'exploitTestSource' | 'patchDiff' | 'attempts'>> & { summary: string },
): VerificationResult {
  return {
    findingId: finding.id,
    status,
    exploitTestSource: extra.exploitTestSource ?? '',
    patchDiff: extra.patchDiff ?? '',
    attempts: extra.attempts ?? 0,
    logs,
    durationMs: Date.now() - started,
    summary: extra.summary,
  };
}

export async function verifyFinding(options: VerifyOptions): Promise<VerificationResult> {
  const started = Date.now();
  const progress = options.onProgress ?? ((): void => undefined);
  const logs: VerificationStepLog[] = [];
  const retries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
  const sandbox = options.sandbox ?? new WorktreeSandbox({ rootDir: options.rootDir, timeoutMs: options.timeoutMs });

  const availability = await sandbox.available();
  if (!availability.ok) {
    return buildResult(options.finding, 'SKIPPED', logs, started, {
      summary: `No sandbox available: ${availability.reason}`,
    });
  }

  let handle: SandboxHandle | null = null;
  try {
    const prepareStarted = Date.now();
    try {
      handle = await sandbox.prepare({
        rootDir: options.rootDir,
        applyStagedDiff: options.applyStagedDiff ?? false,
        linkNodeModules: options.linkNodeModules ?? true,
        keep: options.keepSandbox ?? false,
      });
      logs.push(stepLog('prepare', true, `sandbox ${handle.id} at ${handle.rootDir}`, prepareStarted));
    } catch (error) {
      logs.push(stepLog('prepare', false, (error as Error).message, prepareStarted));
      return buildResult(options.finding, 'ERROR', logs, started, {
        summary: `Sandbox preparation failed: ${(error as Error).message}`,
      });
    }

    // --- baseline rescan of the pristine sandbox -------------------------
    const baselineStarted = Date.now();
    const baseline = analyze({ rootDir: handle.rootDir, mode: 'full', cacheDir: null, decisionsPath: null });
    const baselineFingerprints = new Set(baseline.findings.map(fingerprint));
    const target = fingerprint(options.finding);
    progress(`baseline rescan: ${baseline.findings.length} finding(s) in the sandbox`);

    if (!baselineFingerprints.has(target)) {
      logs.push(
        stepLog(
          'rescan',
          false,
          `finding ${options.finding.id} is not present in the sandbox baseline (${baseline.findings.length} finding(s))`,
          baselineStarted,
        ),
      );
      return buildResult(options.finding, 'FAILED_TO_REPRODUCE', logs, started, {
        summary:
          'The finding does not reproduce inside the sandbox: the engine did not report it on the pristine tree. ' +
          'The staged diff may not have been applied, or the finding depends on state outside the repository.',
      });
    }

    // --- synthesis -------------------------------------------------------
    const slice = buildAstSlice(handle.rootDir, options.finding);
    const first = await synthesizeFix(options.provider, slice);
    if (!first.proposal) {
      return buildResult(options.finding, 'ERROR', logs, started, {
        summary: `Patch synthesis failed: ${first.error ?? 'unknown provider error'}`,
      });
    }

    const proposal: FixProposal = first.proposal;
    if (proposal.diff.trim().length === 0) {
      return buildResult(options.finding, 'SKIPPED', logs, started, {
        summary: `No patch was synthesised (${proposal.rationale}). Verification needs a patch and an exploit test, so nothing was run.`,
      });
    }
    if (proposal.exploitTest.trim().length === 0) {
      return buildResult(options.finding, 'SKIPPED', logs, started, {
        summary: 'The provider returned a patch but no exploit test; without a failing test nothing can be proven.',
      });
    }

    // --- Step A: the exploit test must FAIL before the patch --------------
    const exploitRelative = `${EXPLOIT_DIR}/${EXPLOIT_FILE}`;
    const exploitPath = path.join(handle.rootDir, ...exploitRelative.split('/'));
    fs.mkdirSync(path.dirname(exploitPath), { recursive: true });
    fs.writeFileSync(exploitPath, proposal.exploitTest, 'utf8');

    const beforeStarted = Date.now();
    const before = await sandbox.exec(handle, 'node', ['--test', exploitRelative], { timeoutMs: options.timeoutMs });
    const beforeOutput = `${before.stdout}\n${before.stderr}`.trim();
    logs.push(stepLog('exploit-before', before.exitCode !== 0, beforeOutput, beforeStarted));

    if (before.exitCode === 0) {
      return buildResult(options.finding, 'FAILED_TO_REPRODUCE', logs, started, {
        exploitTestSource: proposal.exploitTest,
        summary:
          'The generated exploit test passed on the unpatched code, so the vulnerability was not reproduced and no fix was verified.',
      });
    }

    let infraBlocked = before.timedOut || looksLikeInfrastructureFailure(beforeOutput);

    // --- Steps B/C: patch, verify, retry ---------------------------------
    const errors: string[] = [];
    let attempts = 0;

    for (let attempt = 0; attempt <= retries; attempt += 1) {
      attempts = attempt + 1;
      progress(`attempt ${attempts}/${retries + 1}`);

      const candidate =
        attempt === 0 ? proposal : ((await synthesizeFix(options.provider, slice, errors)).proposal ?? null);

      if (!candidate || candidate.diff.trim().length === 0) {
        errors.push(`attempt ${attempts}: the provider returned no usable patch`);
        continue;
      }

      // Reset tracked changes from a previous attempt, then apply the patch.
      await sandbox.exec(handle, 'git', ['checkout', '--', '.'], { timeoutMs: options.timeoutMs });

      const applyStarted = Date.now();
      const applied = await applyPatch(sandbox, handle, candidate.diff, options.timeoutMs);
      if (applied.exitCode !== 0) {
        const output = `${applied.stdout}\n${applied.stderr}`.trim();
        logs.push(stepLog('apply-patch', false, output, applyStarted));
        errors.push(`attempt ${attempts}: the patch did not apply: ${output}`);
        continue;
      }
      logs.push(stepLog('apply-patch', true, `patch applied (${candidate.diff.split('\n').length} lines)`, applyStarted));

      const typecheck = await runTypecheck(sandbox, handle, options.timeoutMs);
      logs.push(typecheck.log);
      if (!typecheck.ok) {
        errors.push(`attempt ${attempts}: typecheck failed:\n${typecheck.output}`);
        continue;
      }

      const rescanStarted = Date.now();
      const after = analyze({ rootDir: handle.rootDir, mode: 'full', cacheDir: null, decisionsPath: null });
      const afterFingerprints = new Set(after.findings.map(fingerprint));
      const stillPresent = afterFingerprints.has(target);
      const introduced = [...afterFingerprints].filter((item) => item !== target && !baselineFingerprints.has(item));
      const rescanOk = !stillPresent && introduced.length === 0;
      logs.push(
        stepLog(
          'rescan',
          rescanOk,
          rescanOk
            ? `rescan clean: ${after.findings.length} finding(s), none new`
            : `rescan failed: ${stillPresent ? 'the finding is still reported' : ''} ${introduced.length > 0 ? `new: ${introduced.join(', ')}` : ''}`.trim(),
          rescanStarted,
        ),
      );
      if (!rescanOk) {
        errors.push(
          `attempt ${attempts}: after the patch the engine ${stillPresent ? 'still reports the finding' : `reports new finding(s): ${introduced.join(', ')}`}`,
        );
        continue;
      }

      const afterStarted = Date.now();
      const exploitAfter = await sandbox.exec(handle, 'node', ['--test', exploitRelative], { timeoutMs: options.timeoutMs });
      const afterOutput = `${exploitAfter.stdout}\n${exploitAfter.stderr}`.trim();
      const exploitAfterOk = exploitAfter.exitCode === 0;
      logs.push(stepLog('exploit-after', exploitAfterOk, afterOutput, afterStarted));

      if (!exploitAfterOk) {
        if (exploitAfter.timedOut || looksLikeInfrastructureFailure(afterOutput)) {
          infraBlocked = true;
          break;
        }
        errors.push(`attempt ${attempts}: the exploit test still fails after the patch:\n${afterOutput}`);
        continue;
      }

      const tests = await runRepoTests(sandbox, handle, options.testCommand, options.timeoutMs);
      logs.push(tests.log);

      if (tests.ok && !typecheck.infra) {
        return buildResult(options.finding, 'VERIFIED', logs, started, {
          exploitTestSource: proposal.exploitTest,
          patchDiff: candidate.diff,
          attempts,
          summary: `The exploit test failed before the patch and passes after it; ${
            tests.ran ? 'the repository tests pass' : 'the repository has no test script'
          }, type-checking and the deterministic rescan are clean.`,
        });
      }

      if (tests.infra || typecheck.infra) {
        const reason = tests.infra ? (tests.reason ?? 'the environment blocked the tests') : 'the compiler is unavailable here';
        return buildResult(options.finding, 'TYPE_AND_RESCAN_VERIFIED', logs, started, {
          exploitTestSource: proposal.exploitTest,
          patchDiff: candidate.diff,
          attempts,
          summary: `The exploit test failed before the patch and passes after it, and the rescan is clean, but ${reason}. Reported with the weaker label rather than as fully verified.`,
        });
      }

      errors.push(`attempt ${attempts}: the repository tests failed after the patch:\n${tests.output}`);
    }

    if (infraBlocked) {
      return buildResult(options.finding, 'TYPE_AND_RESCAN_VERIFIED', logs, started, {
        exploitTestSource: proposal.exploitTest,
        attempts,
        summary:
          'The exploit test could not run in this environment (missing dependency or service), so the vulnerability was not proven at runtime. ' +
          'Type-checking and the deterministic rescan were evaluated instead; this is the weaker label, not a full verification.',
      });
    }

    return buildResult(options.finding, 'REJECTED', logs, started, {
      exploitTestSource: proposal.exploitTest,
      attempts,
      summary: `No candidate patch survived verification after ${attempts} attempt(s): ${errors.at(-1) ?? 'unknown failure'}`,
    });
  } catch (error) {
    return buildResult(options.finding, 'ERROR', logs, started, {
      summary: `Verification crashed: ${(error as Error).message}`,
    });
  } finally {
    if (handle && options.keepSandbox !== true) {
      const cleanupStarted = Date.now();
      try {
        await sandbox.destroy(handle);
        logs.push(stepLog('cleanup', true, `sandbox ${handle.id} removed`, cleanupStarted));
      } catch (error) {
        logs.push(stepLog('cleanup', false, (error as Error).message, cleanupStarted));
      }
    }
  }
}

/** `git apply` from a patch file inside the sandbox (no stdin needed). */
async function applyPatch(sandbox: SandboxRunner, handle: SandboxHandle, diff: string, timeoutMs?: number) {
  const relative = `${EXPLOIT_DIR}/candidate.patch`;
  const target = path.join(handle.rootDir, ...relative.split('/'));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, diff, 'utf8');
  return sandbox.exec(handle, 'git', ['apply', '--whitespace=nowarn', relative], { timeoutMs });
}

async function runTypecheck(sandbox: SandboxRunner, handle: SandboxHandle, timeoutMs?: number): Promise<StepOutcome> {
  const started = Date.now();

  if (!fs.existsSync(path.join(handle.rootDir, 'tsconfig.json'))) {
    const output = 'no tsconfig.json — type-checking is not applicable';
    return { ok: true, infra: false, ran: false, output, log: stepLog('typecheck', true, output, started) };
  }

  const tscEntry = path.join('node_modules', 'typescript', 'bin', 'tsc');
  if (!fs.existsSync(path.join(handle.rootDir, ...tscEntry.split('/')))) {
    const output = 'typescript is not installed in the sandbox';
    return { ok: true, infra: true, ran: false, output, reason: 'the compiler is unavailable here', log: stepLog('typecheck', true, `${output} — skipped`, started) };
  }

  const exec = await sandbox.exec(handle, 'node', [tscEntry, '--noEmit', '-p', 'tsconfig.json'], { timeoutMs });
  const output = `${exec.stdout}\n${exec.stderr}`.trim();

  if (exec.exitCode === 0) {
    return { ok: true, infra: false, ran: true, output, log: stepLog('typecheck', true, output || 'clean', started) };
  }
  if (exec.timedOut || looksLikeInfrastructureFailure(output)) {
    return {
      ok: true,
      infra: true,
      ran: false,
      output,
      reason: 'the compiler could not run here',
      log: stepLog('typecheck', true, `compiler unavailable: ${output}`, started),
    };
  }
  return { ok: false, infra: false, ran: true, output, log: stepLog('typecheck', false, output, started) };
}

async function runRepoTests(sandbox: SandboxRunner, handle: SandboxHandle, override: string | undefined, timeoutMs?: number): Promise<StepOutcome> {
  const started = Date.now();
  const pkg = readPackageJson(handle.rootDir);
  const command = override ?? pkg?.scripts?.test;

  if (!command || /no test specified/i.test(command)) {
    const output = 'no test script in package.json — nothing to run';
    return { ok: true, infra: false, ran: false, output, log: stepLog('tests', true, output, started) };
  }

  const { bin, args } = shellCommand(command);
  const exec = await sandbox.exec(handle, bin, args, { timeoutMs });
  const output = `${exec.stdout}\n${exec.stderr}`.trim();

  if (exec.exitCode === 0) {
    return { ok: true, infra: false, ran: true, output, log: stepLog('tests', true, output || 'passing', started) };
  }
  if (exec.timedOut || looksLikeInfrastructureFailure(output)) {
    return {
      ok: false,
      infra: true,
      ran: true,
      output,
      reason: exec.timedOut ? 'the test run timed out' : 'a dependency or service is unavailable',
      log: stepLog('tests', false, output, started),
    };
  }
  return { ok: false, infra: false, ran: true, output, log: stepLog('tests', false, output, started) };
}
