import { spawn } from 'node:child_process';
import type { ExecOptions, ExecResult } from '@proofgate/types';

/**
 * Environment + process hardening for sandbox execution.
 *
 * Everything that reaches the target repository's code is filtered: the
 * sandboxed process sees an allow-list of environment variables (so API keys,
 * cloud tokens and CI secrets in the parent environment are not available to
 * code that might be malicious), a fresh working directory and a hard timeout
 * with a recursive process-tree kill.
 */

/** The PRD's allow-list. */
export const BASE_ENV_ALLOWLIST = ['PATH', 'NODE_ENV', 'TZ'] as const;

/**
 * Variables the host OS needs for a process to start at all.
 *
 * This is a documented deviation from the PRD's `{ PATH, NODE_ENV, TZ }`:
 * on Windows, `node.exe` fails to launch without `SystemRoot`, and some child
 * processes need `PATHEXT`/`TEMP`. None of these carry credentials.
 */
export const PLATFORM_ENV_ALLOWLIST: readonly string[] =
  process.platform === 'win32'
    ? ['SystemRoot', 'SYSTEMROOT', 'PATHEXT', 'TEMP', 'TMP', 'COMSPEC', 'WINDIR']
    : ['HOME', 'LANG', 'LC_ALL'];

export interface SanitizeEnvOptions {
  /** Extra variables to pass through (never a wildcard). */
  extra?: Record<string, string>;
  /** Variables to keep from the parent environment (still allow-listed). */
  inherit?: string[];
}

function findKey(source: NodeJS.ProcessEnv, name: string): string | undefined {
  if (source[name] !== undefined) return name;
  // Windows environment keys are case-insensitive: `Path` and `PATH` are the same variable.
  return Object.keys(source).find((key) => key.toLowerCase() === name.toLowerCase());
}

/**
 * Build the environment for a sandboxed process.
 *
 * Only allow-listed variables survive; `NODE_ENV=test` and `TZ=UTC` are forced
 * so behaviour does not depend on the developer's shell. Keys keep the spelling
 * they had in the parent environment (`Path` stays `Path` on Windows).
 */
export function sanitizeEnv(source: NodeJS.ProcessEnv = process.env, options: SanitizeEnvOptions = {}): Record<string, string> {
  const env: Record<string, string> = {
    NODE_ENV: 'test',
    TZ: 'UTC',
  };

  const inherited = new Set([...BASE_ENV_ALLOWLIST, ...PLATFORM_ENV_ALLOWLIST, ...(options.inherit ?? [])]);
  for (const name of inherited) {
    if (name === 'NODE_ENV' || name === 'TZ') continue;
    const key = findKey(source, name);
    if (key && typeof source[key] === 'string') env[key] = source[key]!;
  }

  for (const [key, value] of Object.entries(options.extra ?? {})) {
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) env[key] = String(value);
  }

  return env;
}

/** Kill a process and every descendant it spawned. Never throws. */
export function killTree(pid: number | undefined): void {
  if (!pid) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
      return;
    }
    // The child is spawned detached, so its pid is the group id.
    process.kill(-pid, 'SIGKILL');
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      /* already gone */
    }
  }
}

export interface RunCommandOptions extends ExecOptions {
  /** Raw command line (used when `args` is not convenient). */
  shell?: boolean;
  /** Written to the child's stdin and closed. */
  input?: string;
  /** Called when the process exceeds `timeoutMs`. */
  onTimeout?: () => void;
}

export const DEFAULT_TIMEOUT_MS = 15_000;

/**
 * Run a command with sanitized env, captured output and a hard timeout.
 *
 * Output is capped so a runaway process cannot exhaust host memory through the
 * log buffer alone.
 */
export async function runCommand(command: string, args: string[], options: RunCommandOptions = {}): Promise<ExecResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const started = Date.now();
  const MAX_OUTPUT = 512 * 1024;

  return new Promise<ExecResult>((resolve) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;

    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env ?? sanitizeEnv(),
      shell: options.shell ?? false,
      windowsHide: true,
      detached: process.platform !== 'win32',
    });

    const timer = setTimeout(() => {
      timedOut = true;
      options.onTimeout?.();
      killTree(child.pid);
    }, timeoutMs);

    const append = (target: 'out' | 'err', chunk: Buffer): void => {
      const text = chunk.toString('utf8');
      if (target === 'out') {
        if (stdout.length < MAX_OUTPUT) stdout += text.slice(0, MAX_OUTPUT - stdout.length);
      } else if (stderr.length < MAX_OUTPUT) {
        stderr += text.slice(0, MAX_OUTPUT - stderr.length);
      }
    };

    child.stdout?.on('data', (chunk: Buffer) => append('out', chunk));
    child.stderr?.on('data', (chunk: Buffer) => append('err', chunk));

    if (options.input !== undefined) {
      child.stdin?.on('error', () => undefined);
      child.stdin?.end(options.input);
    } else {
      child.stdin?.end();
    }

    const finish = (exitCode: number): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ exitCode, stdout, stderr, timedOut, durationMs: Date.now() - started });
    };

    child.on('error', (error: Error) => {
      stderr += `\nspawn error: ${error.message}`;
      finish(127);
    });

    child.on('close', (code) => {
      // A timed-out process may still report a code; be explicit about it.
      finish(timedOut ? 124 : (code ?? 1));
    });
  });
}
