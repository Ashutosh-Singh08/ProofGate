import { randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { ExecOptions, ExecResult, SandboxHandle, SandboxPrepareOptions, SandboxRunner } from '@proofgate/types';
import { DEFAULT_TIMEOUT_MS, runCommand, sanitizeEnv, type SanitizeEnvOptions } from './env-sanitizer';

/** Worktrees older than this are considered orphaned and reaped on startup. */
export const WORKTREE_TTL_MS = 10 * 60 * 1000;

export interface WorktreeSandboxOptions {
  /** Repository the sandbox is created from. */
  rootDir: string;
  /** Where worktrees live; defaults to `<root>/.proofgate/worktrees` per prepare call. */
  worktreesDir?: string;
  /** Per-command timeout; defaults to 15 s (PRD). */
  timeoutMs?: number;
  /** Environment policy handed to every command. */
  env?: SanitizeEnvOptions;
  /** Git binary to use. */
  git?: string;
  /** Invoked when a reaped worktree is removed (logging hook). */
  onReap?: (dir: string) => void;
}

interface Resolved {
  root: string;
  worktrees: string;
}

function gitSync(git: string, args: string[], cwd: string): string {
  return execFileSync(git, args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  });
}

/**
 * Ephemeral git-worktree sandbox.
 *
 * `prepare()` creates a detached worktree at HEAD, optionally applies the
 * staged diff into it and links `node_modules` read-only (a Windows junction,
 * a symlink elsewhere) so tests start in well under a second. Every command
 * runs through {@link runCommand}: sanitized environment, hard timeout,
 * recursive process kill. `destroy()` is idempotent and always prunes.
 */
export class WorktreeSandbox implements SandboxRunner {
  readonly kind = 'worktree' as const;

  private readonly rootDir: string;
  private readonly worktreesDirOption: string | undefined;
  private readonly timeoutMs: number;
  private readonly envOptions: SanitizeEnvOptions;
  private readonly git: string;
  private readonly onReap?: (dir: string) => void;
  /** Live sandboxes: worktree directory -> repository it belongs to. */
  private readonly active = new Map<string, string>();

  constructor(options: WorktreeSandboxOptions) {
    this.rootDir = path.resolve(options.rootDir);
    this.worktreesDirOption = options.worktreesDir ? path.resolve(options.worktreesDir) : undefined;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.envOptions = options.env ?? {};
    this.git = options.git ?? 'git';
    this.onReap = options.onReap;
  }

  private resolve(rootDir?: string): Resolved {
    const root = path.resolve(rootDir ?? this.rootDir);
    const worktrees = this.worktreesDirOption ?? path.join(root, '.proofgate', 'worktrees');
    return { root, worktrees };
  }

  /** True when git is present and `rootDir` is inside a work tree. */
  async available(rootDir: string = this.rootDir): Promise<{ ok: boolean; reason?: string }> {
    const { root } = this.resolve(rootDir);
    if (!fs.existsSync(root)) return { ok: false, reason: `root does not exist: ${root}` };
    const result = await runCommand(this.git, ['rev-parse', '--is-inside-work-tree'], { cwd: root, timeoutMs: 10_000 });
    if (result.exitCode !== 0) {
      return { ok: false, reason: `not a git work tree (${(result.stderr || result.stdout).trim().split('\n')[0]})` };
    }
    return { ok: true };
  }

  /** Remove worktrees left behind by a crashed run. Never throws. */
  reap(now: number = Date.now(), rootDir: string = this.rootDir): number {
    const { root, worktrees } = this.resolve(rootDir);
    let removed = 0;
    try {
      if (!fs.existsSync(worktrees)) return 0;
      for (const entry of fs.readdirSync(worktrees, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const dir = path.join(worktrees, entry.name);
        if (this.active.has(dir)) continue;

        let stale = false;
        try {
          stale = now - fs.statSync(dir).mtimeMs > WORKTREE_TTL_MS;
        } catch {
          stale = true;
        }
        if (!stale) continue;

        this.removeWorktree(dir, root);
        removed += 1;
        this.onReap?.(dir);
      }
    } catch {
      /* reaping is best-effort */
    }
    return removed;
  }

  private removeWorktree(dir: string, root: string): void {
    // A linked `node_modules` must be unlinked *before* anything recursive
    // touches the directory: on Windows a junction is followed by some
    // deletion paths, which would delete the developer's real dependencies.
    this.unlinkLinks(dir);

    try {
      execFileSync(this.git, ['worktree', 'remove', '--force', dir], {
        cwd: root,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch {
      // The worktree may already be unregistered (interrupted prune).
    }
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
    try {
      execFileSync(this.git, ['worktree', 'prune'], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch {
      /* best effort */
    }
  }

  /** Remove the `node_modules` link itself, never its target. */
  private unlinkLinks(dir: string): void {
    const modules = path.join(dir, 'node_modules');
    try {
      if (!fs.lstatSync(modules).isSymbolicLink()) return;
      try {
        fs.unlinkSync(modules);
      } catch {
        // Windows junctions are directories: an empty "rmdir" removes the link.
        fs.rmdirSync(modules);
      }
    } catch {
      /* nothing linked, or already gone */
    }
  }

  async prepare(options: SandboxPrepareOptions): Promise<SandboxHandle> {
    const { root, worktrees } = this.resolve(options.rootDir);

    const availability = await this.available(root);
    if (!availability.ok) throw new Error(`worktree sandbox unavailable: ${availability.reason}`);

    this.reap(Date.now(), root);
    fs.mkdirSync(worktrees, { recursive: true });

    const id = randomUUID();
    const dir = path.join(worktrees, id);
    this.active.set(dir, root);

    try {
      gitSync(this.git, ['worktree', 'add', '--detach', dir, 'HEAD'], root);

      if (options.applyStagedDiff) {
        const diff = gitSync(this.git, ['diff', '--cached', '--binary'], root);
        if (diff.trim().length > 0) {
          const patchPath = path.join(dir, '.proofgate-staged.patch');
          fs.writeFileSync(patchPath, diff, 'utf8');
          const applied = await runCommand(this.git, ['apply', '--allow-empty', path.relative(dir, patchPath)], {
            cwd: dir,
            timeoutMs: this.timeoutMs,
            env: sanitizeEnv(process.env, this.envOptions),
          });
          fs.rmSync(patchPath, { force: true });
          if (applied.exitCode !== 0) {
            throw new Error(`could not apply the staged diff in the sandbox: ${applied.stderr.trim() || applied.stdout.trim()}`);
          }
        }
      }

      let nodeModulesLinked = false;
      const sourceModules = path.join(root, 'node_modules');
      if (options.linkNodeModules && fs.existsSync(sourceModules)) {
        const target = path.join(dir, 'node_modules');
        if (!fs.existsSync(target)) {
          fs.symlinkSync(sourceModules, target, process.platform === 'win32' ? 'junction' : 'dir');
        }
        nodeModulesLinked = true;
      }

      return { id, rootDir: dir, nodeModulesLinked };
    } catch (error) {
      this.active.delete(dir);
      this.removeWorktree(dir, root);
      throw error;
    }
  }

  async exec(handle: SandboxHandle, command: string, args: string[], options: ExecOptions = {}): Promise<ExecResult> {
    return runCommand(command, args, {
      cwd: options.cwd ?? handle.rootDir,
      env: options.env
        ? sanitizeEnv(process.env, { ...this.envOptions, extra: options.env })
        : sanitizeEnv(process.env, this.envOptions),
      timeoutMs: options.timeoutMs ?? this.timeoutMs,
    });
  }

  async destroy(handle: SandboxHandle): Promise<void> {
    const root = this.active.get(handle.rootDir) ?? this.rootDir;
    this.active.delete(handle.rootDir);
    // `node_modules` is a link inside the worktree, so removing the directory
    // removes it — the host copy is never touched.
    this.removeWorktree(handle.rootDir, root);
  }

  /** Worktree directories currently owned by this instance. */
  get activeSandboxes(): string[] {
    return [...this.active.keys()];
  }
}
