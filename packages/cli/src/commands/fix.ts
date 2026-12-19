import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { analyze } from '@proofgate/core';
import type { AdvisoryResult, Finding, LLMProvider, SandboxRunner, VerificationResult } from '@proofgate/types';
import {
  buildAstSlice,
  DisabledProvider,
  DockerSandbox,
  GeminiProvider,
  OllamaProvider,
  triageFinding,
  verifyFinding,
  type ProviderKind,
} from '@proofgate/verifier';
import { proofgateDir, writeFileEnsureDir, type CliDeps } from '../io';
import { findFinding } from './decide';

/**
 * `proofgate fix` — exploit-verified remediation (milestone 5).
 *
 * The command never "fixes" anything on its own: it asks the configured
 * provider for a patch *and* an exploit test, proves the exploit fails before
 * the patch and passes after it, and only then writes the patch next to the
 * repository. `--apply` puts an accepted patch into the working tree.
 */

const PROVIDERS: ProviderKind[] = ['disabled', 'ollama', 'gemini'];
export const SANDBOXES = ['git', 'docker'] as const;
export type SandboxKind = (typeof SANDBOXES)[number];
const VERIFY_IGNORE_ENTRY = '.proofgate/verify/';

export interface FixOptions {
  provider?: string;
  model?: string;
  apply?: boolean;
  out?: string;
  json?: boolean;
  explain?: boolean;
  staged?: boolean;
  retries?: number;
  timeout?: number;
  noLinkNodeModules?: boolean;
  keepSandbox?: boolean;
  /** `git` (ephemeral worktree, the default) or `docker` (hardened container). */
  sandbox?: string;
}

export interface FixOverrides {
  /** Injected in tests instead of a real provider. */
  provider?: LLMProvider;
  /** Injected in tests instead of a real sandbox runner. */
  sandbox?: SandboxRunner;
}

export interface FixResult {
  exitCode: number;
  finding?: Finding;
  result?: VerificationResult;
  patchPath?: string;
  exploitPath?: string;
  applied?: boolean;
  advisory?: AdvisoryResult;
}

function makeProvider(kind: ProviderKind, env: NodeJS.ProcessEnv, model?: string): LLMProvider {
  if (kind === 'ollama') return new OllamaProvider({ baseUrl: env.OLLAMA_HOST, model: model ?? env.OLLAMA_MODEL });
  if (kind === 'gemini') {
    const apiKey = env.GEMINI_API_KEY;
    if (!apiKey) throw new Error('the gemini provider requires GEMINI_API_KEY');
    return new GeminiProvider({ apiKey, model: model ?? env.GEMINI_MODEL });
  }
  return new DisabledProvider();
}

/**
 * The runner for a `--sandbox` choice.
 *
 * `git` returns `undefined` on purpose: `verifyFinding` then uses its default
 * ephemeral git-worktree sandbox, so the default path is exactly what it was.
 */
export function createSandboxRunner(kind: SandboxKind, rootDir: string, timeoutMs?: number): SandboxRunner | undefined {
  if (kind === 'docker') return new DockerSandbox({ rootDir, timeoutMs });
  return undefined;
}

function safeFileName(value: string): string {
  return value.replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'finding';
}

/** Ignore non-numeric or out-of-range flags instead of propagating `NaN` into a timeout. */
function boundedNumber(value: number | undefined, minimum: number): number | undefined {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < minimum) return undefined;
  return Math.floor(value);
}

/** Verification artefacts must never be committed by accident. */
function ensureVerifyIgnored(rootDir: string): void {
  const gitignore = path.join(rootDir, '.gitignore');
  try {
    const existing = fs.existsSync(gitignore) ? fs.readFileSync(gitignore, 'utf8') : '';
    if (existing.split(/\r?\n/).some((line) => line.trim() === VERIFY_IGNORE_ENTRY)) return;
    const prefix = existing.length === 0 || existing.endsWith('\n') ? '' : '\n';
    fs.writeFileSync(gitignore, `${existing}${prefix}${VERIFY_IGNORE_ENTRY}\n`, 'utf8');
  } catch {
    /* a read-only .gitignore is not a reason to fail verification */
  }
}

function gitApply(rootDir: string, patchPath: string, checkOnly: boolean): { ok: boolean; error?: string } {
  const args = ['apply', '--whitespace=nowarn', ...(checkOnly ? ['--check'] : []), patchPath];
  try {
    execFileSync('git', args, { cwd: rootDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: true };
  } catch (error) {
    const stderr = (error as { stderr?: string }).stderr ?? '';
    return { ok: false, error: (stderr || (error as Error).message).trim() };
  }
}

function statusExitCode(status: VerificationResult['status']): number {
  if (status === 'VERIFIED' || status === 'TYPE_AND_RESCAN_VERIFIED') return 0;
  if (status === 'REJECTED' || status === 'FAILED_TO_REPRODUCE') return 1;
  return 2; // SKIPPED / ERROR: nothing was proven, and it is not the code's fault
}

export async function runFix(deps: CliDeps, id: string, options: FixOptions = {}, overrides: FixOverrides = {}): Promise<FixResult> {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd);

  const requested = (options.provider ?? deps.env.PROOFGATE_LLM ?? 'disabled').toLowerCase();
  if (!PROVIDERS.includes(requested as ProviderKind)) {
    io.err(`--provider must be one of: ${PROVIDERS.join(', ')} (got "${requested}")`);
    return { exitCode: 2 };
  }
  const kind = requested as ProviderKind;

  const requestedSandbox = (options.sandbox ?? 'git').toLowerCase();
  if (!SANDBOXES.includes(requestedSandbox as SandboxKind)) {
    io.err(`--sandbox must be one of: ${SANDBOXES.join(', ')} (got "${options.sandbox}")`);
    return { exitCode: 2 };
  }
  const sandboxKind = requestedSandbox as SandboxKind;

  let provider: LLMProvider;
  if (overrides.provider) {
    provider = overrides.provider;
  } else {
    try {
      provider = makeProvider(kind, deps.env, options.model);
    } catch (error) {
      io.err(`${(error as Error).message} (set PROOFGATE_LLM=ollama for a local model, or pass --provider disabled)`);
      return { exitCode: 2 };
    }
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

  const sandbox = overrides.sandbox ?? createSandboxRunner(sandboxKind, rootDir, boundedNumber(options.timeout, 1));

  const result = await verifyFinding({
    rootDir,
    finding,
    provider,
    ...(sandbox ? { sandbox } : {}),
    applyStagedDiff: options.staged ?? false,
    linkNodeModules: options.noLinkNodeModules !== true,
    maxRetries: boundedNumber(options.retries, 0),
    timeoutMs: boundedNumber(options.timeout, 1),
    keepSandbox: options.keepSandbox,
    onProgress: (line) => {
      if (!options.json) io.err(`  ${line}`);
    },
  });

  const accepted = result.status === 'VERIFIED' || result.status === 'TYPE_AND_RESCAN_VERIFIED';
  const fileStem = safeFileName(finding.id);
  let patchPath: string | undefined;
  let exploitPath: string | undefined;
  let applied: boolean | undefined;

  if (accepted && result.patchDiff.trim().length > 0) {
    patchPath = options.out ? path.resolve(cwd, options.out) : path.join(proofgateDir(rootDir), 'verify', `${fileStem}.patch`);
    writeFileEnsureDir(patchPath, result.patchDiff.endsWith('\n') ? result.patchDiff : `${result.patchDiff}\n`);

    const verifyDir = path.join(proofgateDir(rootDir), 'verify');
    exploitPath = path.join(verifyDir, `${fileStem}.exploit.test.js`);
    if (result.exploitTestSource.trim().length > 0) writeFileEnsureDir(exploitPath, result.exploitTestSource);
    ensureVerifyIgnored(rootDir);

    if (options.apply) {
      const check = gitApply(rootDir, patchPath, true);
      if (!check.ok) {
        io.err(`the verified patch does not apply to the current working tree: ${check.error}`);
        io.err(`it was written to ${patchPath}; apply it by hand once the tree matches the sandbox base.`);
        return { exitCode: 2, finding, result, patchPath, exploitPath, applied: false };
      }
      const apply = gitApply(rootDir, patchPath, false);
      if (!apply.ok) {
        io.err(`git apply failed: ${apply.error}`);
        return { exitCode: 2, finding, result, patchPath, exploitPath, applied: false };
      }
      applied = true;
    }
  } else if (options.apply) {
    io.err(`nothing was applied: the patch was not accepted (${result.status}).`);
  }

  let advisory: AdvisoryResult | undefined;
  if (options.explain) {
    const triage = await triageFinding(provider, buildAstSlice(rootDir, finding));
    advisory = triage.advisory;
    if (triage.vetoAttempt) io.err('warning: the provider tried to use a veto field; the AI layer cannot change the gate.');
  }

  const exitCode = statusExitCode(result.status);

  if (options.json) {
    io.out(
      JSON.stringify(
        {
          finding: {
            id: finding.id,
            ruleId: finding.ruleId,
            cwe: finding.cwe,
            filePath: finding.filePath,
            startLine: finding.startLine,
            symbolName: finding.symbolName,
          },
          provider: provider.name,
          sandbox: sandboxKind,
          result,
          ...(patchPath ? { patchPath } : {}),
          ...(exploitPath ? { exploitPath } : {}),
          ...(applied === undefined ? {} : { applied }),
          ...(advisory ? { advisory } : {}),
        },
        null,
        2,
      ),
    );
  } else {
    io.out(`ProofGate fix: ${result.status}`);
    io.out(`  finding   ${finding.id} — ${finding.title}`);
    io.out(`  location  ${finding.filePath}:${finding.startLine} — ${finding.symbolName}`);
    io.out(`  provider  ${provider.name}`);
    io.out(`  sandbox   ${sandboxKind === 'docker' ? 'docker (network-less container)' : 'git (ephemeral worktree)'}`);
    io.out(`  attempts  ${result.attempts} (${result.durationMs} ms)`);
    io.out(`  summary   ${result.summary}`);
    for (const log of result.logs) {
      io.out(`  ${log.ok ? 'ok  ' : 'FAIL'} ${log.step.padEnd(14)} ${log.durationMs} ms`);
    }
    if (patchPath) io.out(`  patch     ${patchPath}`);
    if (exploitPath) io.out(`  exploit   ${exploitPath}`);
    if (applied) io.out('  applied   the patch is in your working tree (review it, then commit)');
    if (advisory) {
      io.out(`  advisory  ${advisory.explanation}`);
      io.out(`  escalate  ${advisory.escalateToHuman ? 'yes' : 'no'} — ${advisory.confidenceNote}`);
    }
    if (!accepted) io.out('  no patch was written: ProofGate only writes patches it could verify.');
    if (result.status === 'SKIPPED' && provider.name === 'disabled') {
      io.out('');
      io.out('No LLM provider is configured, so nothing could be synthesised.');
      io.out('Set PROOFGATE_LLM=ollama (local, no data leaves the machine) or PROOFGATE_LLM=gemini + GEMINI_API_KEY.');
    }
  }

  return { exitCode, finding, result, patchPath, exploitPath, applied, advisory };
}
