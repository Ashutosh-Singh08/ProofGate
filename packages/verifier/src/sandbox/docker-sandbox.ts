import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { ExecOptions, ExecResult, SandboxHandle, SandboxPrepareOptions, SandboxRunner } from '@proofgate/types';
import { DEFAULT_TIMEOUT_MS, runCommand, sanitizeEnv, type SanitizeEnvOptions } from './env-sanitizer';

/**
 * Hardened Docker sandbox.
 *
 * The shape of a run:
 *
 * 1. the repository is **exported** (a private `git clone` of HEAD, never a
 *    worktree, so the host repository's `.git` is not touched at all) into
 *    `<workspaces>/<id>/workspace`; the staged diff is applied to a *copy* of
 *    it in `<workspaces>/<id>/scratch`,
 * 2. a container is started with the PRD hardening — `--network=none`,
 *    `--memory=512m`, `--cpus=0.5`, `--pids-limit=64`, `--read-only`,
 *    `--tmpfs /tmp:rw,noexec,nosuid,size=128m`, `--init`, `no-new-privileges`,
 * 3. the pristine export is mounted **read-only** at `/workspace` and the
 *    writable scratch copy **read-write** at `/scratch`; that is the only place
 *    a patch can be applied, and the host repository is never mounted,
 * 4. every command runs through `docker exec` with an argv array (no shell), an
 *    allow-listed environment (`env-sanitizer.ts`) and a hard timeout; on
 *    timeout the container is killed and removed,
 * 5. `destroy()` removes container + workspace and is idempotent; crashed runs
 *    are reaped by TTL on the next `prepare()`.
 *
 * Nothing about a command line is ever built by string interpolation of
 * untrusted input: docker is always spawned with an argument vector.
 */

/** Sandbox workspaces and containers older than this are considered orphaned. */
export const DOCKER_SANDBOX_TTL_MS = 10 * 60 * 1000;

/** Image the sandbox runs in (override with `image` or `$PROOFGATE_SANDBOX_IMAGE`). */
export const DEFAULT_SANDBOX_IMAGE = 'proofgate/sandbox:node22';

/** Label every sandbox container carries, so stray containers can be found. */
export const SANDBOX_LABEL = 'proofgate.sandbox';
export const SANDBOX_ID_LABEL = 'proofgate.sandbox-id';

/** Container paths. */
export const CONTAINER_SCRATCH = '/scratch';
export const CONTAINER_PRISTINE = '/workspace';

/**
 * Environment variables of the *host* that must never be forwarded: inside a
 * Linux container a Windows `PATH`/`SystemRoot` is either meaningless or
 * actively harmful (it would replace the image's `PATH` and break every exec).
 */
const HOST_ONLY_ENV = new Set([
  'path',
  'systemroot',
  'windir',
  'pathext',
  'comspec',
  'temp',
  'tmp',
  'userprofile',
  'appdata',
  'localappdata',
  'programdata',
  'programfiles',
  'programfiles(x86)',
  'onedrive',
  'homedrive',
  'homepath',
]);

/** Docker client variables that must survive sanitising or the CLI cannot reach the daemon. */
const DOCKER_CLIENT_ENV = ['DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY', 'DOCKER_CONFIG'];

export interface DockerSandboxOptions {
  /** Repository the sandbox is created from. */
  rootDir: string;
  /** Where workspaces live; defaults to a directory under the OS temp dir (never inside the repository). */
  workspacesDir?: string;
  /** Container image; defaults to `$PROOFGATE_SANDBOX_IMAGE` or `proofgate/sandbox:node22`. */
  image?: string;
  /** Dockerfile used by {@link DockerSandbox.ensureImage} when the image is missing. */
  dockerfile?: string;
  /** Per-command timeout; defaults to 15 s (PRD). */
  timeoutMs?: number;
  /** Environment policy handed to every command. */
  env?: SanitizeEnvOptions;
  /** Docker binary to use. */
  docker?: string;
  /** Git binary to use. */
  git?: string;
  /** PRD hardening knobs. */
  memory?: string;
  cpus?: string;
  pidsLimit?: number;
  tmpfsSize?: string;
  /** How long `npm ci` / `pnpm install` may take when seeding the dependency volume. */
  depsTimeoutMs?: number;
  /** TTL for reaping crashed runs; defaults to {@link DOCKER_SANDBOX_TTL_MS}. */
  ttlMs?: number;
  /** Invoked when a stale workspace/container is reaped. */
  onReap?: (what: string) => void;
  /** Receives every honest note (cache hits/misses, fallbacks). */
  onLog?: (line: string) => void;
}

export type DepsState = 'hit' | 'miss' | 'none';

export interface DepsInfo {
  state: DepsState;
  /** Named volume, when one is involved. */
  volume?: string;
  /** `package-lock.json` | `pnpm-lock.yaml` | undefined. */
  lockfile?: string;
  manager?: 'npm' | 'pnpm';
  /** Why there is no warm cache (always present for `none` and for a failed `miss`). */
  reason?: string;
  durationMs?: number;
}

export interface DockerSandboxHandle extends SandboxHandle {
  containerName: string;
  /** Host directory mounted read-only at `/workspace` (pristine export). */
  pristineDir: string;
  /** Host directory mounted read-write at `/scratch` (where patches are applied). */
  scratchDir: string;
  /** Dependency cache outcome — never hidden. */
  deps: DepsInfo;
  /** Prepare-time notes (cache misses, fallbacks). */
  notes: string[];
}

interface ActiveSandbox {
  id: string;
  root: string;
  base: string;
  pristine: string;
  scratch: string;
  containerName: string;
  keep: boolean;
  removed: boolean;
  notes: string[];
}

function sha256(buffer: Buffer): string {
  return createHash('sha256').update(buffer).digest('hex');
}

/** Forward slashes: docker understands `C:/x/y`, and it avoids `:` ambiguity in `-v` specs. */
function mountPath(hostPath: string): string {
  return path.resolve(hostPath).replace(/\\/g, '/');
}

function firstLine(text: string): string {
  return text.trim().split('\n')[0]?.trim() ?? '';
}

function tail(text: string, lines = 8): string {
  return text.trim().split('\n').slice(-lines).join('\n').trim();
}

/**
 * Environment for a process **inside** the container.
 *
 * The host environment is never forwarded: `sanitizeEnv` reduces it to the
 * allow-list, host-OS-only keys are dropped (a Windows `PATH` would break the
 * container) and the container's own defaults are forced on top.
 */
export function containerEnv(options: SanitizeEnvOptions = {}, extra?: Record<string, string>): Record<string, string> {
  const sanitized = sanitizeEnv(process.env, {
    extra: { ...(options.extra ?? {}), ...(extra ?? {}) },
    inherit: options.inherit,
  });

  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(sanitized)) {
    if (HOST_ONLY_ENV.has(key.toLowerCase())) continue;
    env[key] = value;
  }

  // The root filesystem is read-only, so anything that wants a home or a temp
  // directory must be pointed at the tmpfs.
  env.NODE_ENV = 'test';
  env.TZ = 'UTC';
  env.HOME = '/tmp';
  env.TMPDIR = '/tmp';
  // The workspace is owned by the host user; git inside the container must not
  // refuse to touch it ("detected dubious ownership").
  env.GIT_CONFIG_COUNT = '1';
  env.GIT_CONFIG_KEY_0 = 'safe.directory';
  env.GIT_CONFIG_VALUE_0 = '*';
  return env;
}

function envArgs(env: Record<string, string>): string[] {
  const args: string[] = [];
  for (const [key, value] of Object.entries(env)) args.push('--env', `${key}=${value}`);
  return args;
}

/** npn/pnpm install scripts. Constant strings — no repository data is interpolated. */
const SEED_SCRIPTS: Record<'npm' | 'pnpm', string> = {
  npm:
    'set -e; mkdir -p /tmp/build; cp /manifest/package.json /manifest/package-lock.json /tmp/build/; ' +
    'cd /tmp/build; npm ci --omit=dev --no-audit --no-fund; ' +
    'rm -rf /deps/* /deps/.[!.]* 2>/dev/null || true; cp -a node_modules/. /deps/; touch /deps/.proofgate-seeded',
  pnpm:
    'set -e; mkdir -p /tmp/build; cp -r /manifest/. /tmp/build/; ' +
    'cd /tmp/build; corepack pnpm install --frozen-lockfile --prod --ignore-scripts; ' +
    'rm -rf /deps/* /deps/.[!.]* 2>/dev/null || true; cp -a node_modules/. /deps/; touch /deps/.proofgate-seeded',
};

const SEEDED_MARKER = '.proofgate-seeded';

/**
 * Ephemeral, network-less Docker sandbox.
 *
 * Unlike {@link WorktreeSandbox} it never links the host's `node_modules`:
 * dependencies come from a warm named volume keyed by the lockfile hash, so a
 * routine run performs no installation at all.
 */
export class DockerSandbox implements SandboxRunner {
  readonly kind = 'docker' as const;

  private readonly rootDir: string;
  private readonly workspacesDirOption: string | undefined;
  private readonly image: string;
  private readonly dockerfileOption: string | undefined;
  private readonly timeoutMs: number;
  private readonly envOptions: SanitizeEnvOptions;
  private readonly dockerBin: string;
  private readonly gitBin: string;
  private readonly memory: string;
  private readonly cpus: string;
  private readonly pidsLimit: number;
  private readonly tmpfsSize: string;
  private readonly depsTimeoutMs: number;
  private readonly ttlMs: number;
  private readonly onReap?: (what: string) => void;
  private readonly onLog?: (line: string) => void;

  private readonly active = new Map<string, ActiveSandbox>();
  /** Volumes this instance already verified as seeded (avoids a container start per prepare). */
  private readonly seededVolumes = new Set<string>();
  /** Container removals that are still in flight (after a timeout). */
  private readonly pendingRemovals = new Map<string, Promise<void>>();

  constructor(options: DockerSandboxOptions) {
    this.rootDir = path.resolve(options.rootDir);
    this.workspacesDirOption = options.workspacesDir ? path.resolve(options.workspacesDir) : undefined;
    this.image = options.image ?? process.env.PROOFGATE_SANDBOX_IMAGE ?? DEFAULT_SANDBOX_IMAGE;
    this.dockerfileOption = options.dockerfile ? path.resolve(options.dockerfile) : undefined;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.envOptions = options.env ?? {};
    this.dockerBin = options.docker ?? 'docker';
    this.gitBin = options.git ?? 'git';
    this.memory = options.memory ?? '512m';
    this.cpus = options.cpus ?? '0.5';
    this.pidsLimit = options.pidsLimit ?? 64;
    this.tmpfsSize = options.tmpfsSize ?? '128m';
    this.depsTimeoutMs = options.depsTimeoutMs ?? 10 * 60 * 1000;
    this.ttlMs = options.ttlMs ?? DOCKER_SANDBOX_TTL_MS;
    this.onReap = options.onReap;
    this.onLog = options.onLog;
  }

  private log(line: string): void {
    this.onLog?.(line);
  }

  private resolve(rootDir?: string): { root: string; workspaces: string } {
    const root = path.resolve(rootDir ?? this.rootDir);
    // Deliberately outside the repository: a full export inside the working
    // tree would show up in `git status` while a verification is running.
    const workspaces = this.workspacesDirOption ?? path.join(os.tmpdir(), 'proofgate-docker-sandboxes');
    return { root, workspaces };
  }

  /** Environment for the docker/git *client* processes on the host. */
  private clientEnv(): Record<string, string> {
    return sanitizeEnv(process.env, {
      ...this.envOptions,
      inherit: [...DOCKER_CLIENT_ENV, ...(this.envOptions.inherit ?? [])],
    });
  }

  private docker(args: string[], timeoutMs: number, cwd?: string): Promise<ExecResult> {
    return runCommand(this.dockerBin, args, { env: this.clientEnv(), timeoutMs, cwd });
  }

  /** Synchronous docker call, used by the (synchronous) reaper. Never throws. */
  private dockerSync(args: string[], timeoutMs = 20_000): string | null {
    try {
      return execFileSync(this.dockerBin, args, {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: timeoutMs,
        env: this.clientEnv(),
        maxBuffer: 16 * 1024 * 1024,
      });
    } catch {
      return null;
    }
  }

  private async git(args: string[], cwd: string, timeoutMs: number): Promise<ExecResult> {
    return runCommand(this.gitBin, args, { cwd, env: this.clientEnv(), timeoutMs });
  }

  private resolveDockerfile(): string | undefined {
    const candidates = [
      this.dockerfileOption,
      path.join(__dirname, 'Dockerfile'),
      path.resolve(__dirname, '..', '..', 'src', 'sandbox', 'Dockerfile'),
    ].filter((candidate): candidate is string => typeof candidate === 'string');
    return candidates.find((candidate) => fs.existsSync(candidate));
  }

  private async imagePresent(): Promise<boolean> {
    const inspect = await this.docker(['image', 'inspect', this.image], 30_000);
    return inspect.exitCode === 0;
  }

  /**
   * Build the sandbox image when it is missing.
   *
   * Deliberately explicit: `available()` never builds (it would be a surprising
   * network operation behind a "can I run?" question), the caller decides.
   */
  async ensureImage(): Promise<{ ok: boolean; reason?: string }> {
    if (await this.imagePresent()) return { ok: true };

    const dockerfile = this.resolveDockerfile();
    if (!dockerfile) {
      return { ok: false, reason: `the sandbox image ${this.image} is not present and no Dockerfile was found to build it` };
    }
    this.log(`building the sandbox image ${this.image} from ${dockerfile}`);
    const build = await this.docker(['build', '--tag', this.image, '--file', dockerfile, path.dirname(dockerfile)], 15 * 60_000);
    if (build.exitCode !== 0) {
      return { ok: false, reason: `could not build ${this.image}: ${tail(`${build.stdout}\n${build.stderr}`)}` };
    }
    return (await this.imagePresent()) ? { ok: true } : { ok: false, reason: `the build of ${this.image} reported success but the image is still missing` };
  }

  /**
   * Whether the sandbox can be used right now.
   *
   * Honest by construction: a stopped daemon, a Windows-container daemon or a
   * missing image all return `{ ok: false, reason }` rather than failing later.
   */
  async available(rootDir: string = this.rootDir): Promise<{ ok: boolean; reason?: string }> {
    const { root } = this.resolve(rootDir);

    const info = await this.docker(['info', '--format', '{{.ServerVersion}}|{{.OSType}}'], 30_000);
    if (info.exitCode !== 0) {
      return { ok: false, reason: `the docker daemon is not reachable (${firstLine(info.stderr || info.stdout) || `exit ${info.exitCode}`})` };
    }
    const [serverVersion = '', osType = ''] = info.stdout.trim().split('|');
    if (!serverVersion) return { ok: false, reason: 'the docker daemon did not report a server version' };
    if (osType !== 'linux') {
      return { ok: false, reason: `the docker daemon serves ${osType} containers; the sandbox image is Linux` };
    }

    if (!fs.existsSync(root)) return { ok: false, reason: `root does not exist: ${root}` };
    const rev = await this.git(['rev-parse', '--is-inside-work-tree'], root, 20_000);
    if (rev.exitCode !== 0) {
      return { ok: false, reason: `not a git work tree (${firstLine(rev.stderr || rev.stdout)})` };
    }

    if (!(await this.imagePresent())) {
      const dockerfile = this.resolveDockerfile();
      const hint = dockerfile ? `docker build -t ${this.image} -f "${dockerfile}" "${path.dirname(dockerfile)}"` : `docker pull ${this.image}`;
      return { ok: false, reason: `the sandbox image ${this.image} is not present (build or pull it: ${hint}, or call ensureImage())` };
    }

    return { ok: true };
  }

  /** Remove workspaces and containers left behind by a crashed run. Never throws. */
  reap(now: number = Date.now(), rootDir: string = this.rootDir): number {
    const { workspaces } = this.resolve(rootDir);
    let removed = 0;
    const reapedIds = new Set<string>();

    try {
      if (fs.existsSync(workspaces)) {
        for (const entry of fs.readdirSync(workspaces, { withFileTypes: true })) {
          if (!entry.isDirectory()) continue;
          const dir = path.join(workspaces, entry.name);
          if (this.active.has(entry.name)) continue;

          let stale = false;
          try {
            stale = now - fs.statSync(dir).mtimeMs > this.ttlMs;
          } catch {
            stale = true;
          }
          if (!stale) continue;

          this.dockerSync(['rm', '--force', '--volumes', `proofgate-sandbox-${entry.name}`], 60_000);
          try {
            fs.rmSync(dir, { recursive: true, force: true });
          } catch {
            /* best effort */
          }
          reapedIds.add(entry.name);
          removed += 1;
          this.onReap?.(dir);
        }
      }
    } catch {
      /* reaping is best-effort */
    }

    // Containers whose workspace directory was already deleted.
    const list = this.dockerSync(['ps', '--all', '--quiet', '--filter', `label=${SANDBOX_LABEL}=1`]);
    if (list) {
      for (const id of list.split('\n').map((line) => line.trim()).filter(Boolean)) {
        const detail = this.dockerSync(['inspect', '--format', `{{.Created}}|{{.Name}}|{{index .Config.Labels "${SANDBOX_ID_LABEL}"}}`, id]);
        if (!detail) continue;
        const [created = '', rawName = '', labelId = ''] = detail.trim().split('|');
        const name = rawName.replace(/^\//, '');
        if (labelId && this.active.has(labelId)) continue;
        if (labelId && reapedIds.has(labelId)) continue;

        const createdMs = Date.parse(created);
        if (!Number.isFinite(createdMs) || now - createdMs <= this.ttlMs) continue;

        this.dockerSync(['rm', '--force', '--volumes', id], 60_000);
        removed += 1;
        this.onReap?.(`container ${name}`);
      }
    }

    return removed;
  }

  async prepare(options: SandboxPrepareOptions): Promise<DockerSandboxHandle> {
    const { root, workspaces } = this.resolve(options.rootDir);

    const availability = await this.available(root);
    if (!availability.ok) throw new Error(`docker sandbox unavailable: ${availability.reason}`);

    this.reap(Date.now(), root);
    fs.mkdirSync(workspaces, { recursive: true });

    const id = randomUUID();
    const base = path.join(workspaces, id);
    const pristine = path.join(base, 'workspace');
    const scratch = path.join(base, 'scratch');
    const containerName = `proofgate-sandbox-${id}`;
    const notes: string[] = [];
    const note = (line: string): void => {
      notes.push(line);
      this.log(line);
    };

    const record: ActiveSandbox = { id, root, base, pristine, scratch, containerName, keep: options.keep === true, removed: false, notes };
    this.active.set(id, record);

    try {
      // --- export HEAD into the pristine directory ------------------------
      const head = await this.git(['rev-parse', 'HEAD'], root, 30_000);
      if (head.exitCode !== 0) {
        throw new Error(`could not resolve HEAD in ${root}: ${firstLine(head.stderr || head.stdout)}`);
      }
      const revision = head.stdout.trim();
      fs.mkdirSync(base, { recursive: true });

      const clone = await this.git(
        ['clone', '--quiet', '--no-checkout', '--local', '--no-hardlinks', '--config', 'core.autocrlf=false', root, pristine],
        root,
        300_000,
      );
      if (clone.exitCode !== 0) {
        throw new Error(`could not export the repository: ${firstLine(clone.stderr || clone.stdout)}`);
      }
      const checkout = await this.git(['checkout', '--quiet', '--detach', revision], pristine, 300_000);
      if (checkout.exitCode !== 0) {
        throw new Error(`could not check out ${revision}: ${firstLine(checkout.stderr || checkout.stdout)}`);
      }

      // --- writable scratch copy ------------------------------------------
      fs.cpSync(pristine, scratch, { recursive: true, force: true, errorOnExist: false });

      if (options.applyStagedDiff) {
        const diff = await this.git(['diff', '--cached', '--binary'], root, 60_000);
        if (diff.exitCode !== 0) throw new Error(`could not read the staged diff: ${firstLine(diff.stderr)}`);
        if (diff.stdout.trim().length > 0) {
          const patchPath = path.join(scratch, '.proofgate-staged.patch');
          fs.writeFileSync(patchPath, diff.stdout, 'utf8');
          const applied = await this.git(['apply', '--allow-empty', path.relative(scratch, patchPath)], scratch, this.timeoutMs);
          fs.rmSync(patchPath, { force: true });
          if (applied.exitCode !== 0) {
            throw new Error(`could not apply the staged diff in the sandbox: ${firstLine(applied.stderr || applied.stdout)}`);
          }
        }
      }

      // --- warm dependency volume ----------------------------------------
      const deps = await this.prepareDeps(record, options, note);

      // --- container ------------------------------------------------------
      const runArgs = [
        'run',
        '--detach',
        '--name',
        containerName,
        '--label',
        `${SANDBOX_LABEL}=1`,
        '--label',
        `${SANDBOX_ID_LABEL}=${id}`,
        '--network=none',
        '--memory',
        this.memory,
        '--cpus',
        this.cpus,
        '--pids-limit',
        String(this.pidsLimit),
        '--read-only',
        '--tmpfs',
        `/tmp:rw,noexec,nosuid,size=${this.tmpfsSize}`,
        '--init',
        '--security-opt',
        'no-new-privileges',
        '--volume',
        `${mountPath(pristine)}:${CONTAINER_PRISTINE}:ro`,
        '--volume',
        `${mountPath(scratch)}:${CONTAINER_SCRATCH}:rw`,
        ...(deps.state !== 'none' ? ['--volume', `${deps.volume}:${CONTAINER_SCRATCH}/node_modules`] : []),
        ...envArgs(containerEnv(this.envOptions)),
        '--workdir',
        CONTAINER_SCRATCH,
        this.image,
        'tail',
        '-f',
        '/dev/null',
      ];

      const started = await this.docker(runArgs, 120_000);
      if (started.exitCode !== 0) {
        throw new Error(`could not start the sandbox container: ${firstLine(started.stderr || started.stdout)}`);
      }

      return {
        id,
        rootDir: scratch,
        nodeModulesLinked: deps.state !== 'none',
        containerName,
        pristineDir: pristine,
        scratchDir: scratch,
        deps,
        notes,
      };
    } catch (error) {
      this.active.delete(id);
      await this.removeContainer(containerName);
      try {
        fs.rmSync(base, { recursive: true, force: true });
      } catch {
        /* best effort */
      }
      throw error;
    }
  }

  /**
   * Resolve (and seed on a miss) the dependency volume for this workspace.
   *
   * A miss is always reported through the handle and `onLog`; when seeding
   * fails the volume is simply not mounted, so the sandbox still runs with
   * whatever dependencies the repository shipped.
   */
  private async prepareDeps(record: ActiveSandbox, options: SandboxPrepareOptions, note: (line: string) => void): Promise<DepsInfo> {
    if (options.linkNodeModules === false) {
      return { state: 'none', reason: 'dependency linking is disabled for this run' };
    }

    const npmLock = path.join(record.scratch, 'package-lock.json');
    const pnpmLock = path.join(record.scratch, 'pnpm-lock.yaml');
    let manager: 'npm' | 'pnpm';
    let lockPath: string;
    if (fs.existsSync(npmLock)) {
      manager = 'npm';
      lockPath = npmLock;
    } else if (fs.existsSync(pnpmLock)) {
      manager = 'pnpm';
      lockPath = pnpmLock;
    } else {
      return { state: 'none', reason: 'the repository has no lockfile, so there is nothing to warm' };
    }

    const lockfile = path.basename(lockPath);
    // Docker volume names cannot contain ":", so the documented
    // `proofgate-deps:<sha256>` key is written `proofgate-deps-<sha256>`.
    const volume = `proofgate-deps-${sha256(fs.readFileSync(lockPath))}`;

    if (await this.volumeSeeded(volume)) {
      this.seededVolumes.add(volume);
      note(`deps cache hit: ${volume} (${manager}, ${lockfile})`);
      return { state: 'hit', volume, lockfile, manager };
    }

    note(`deps cache miss: seeding ${volume} with ${manager === 'npm' ? 'npm ci --omit=dev' : 'pnpm install --frozen-lockfile'} (this container is the only step with network access)`);
    const started = Date.now();

    const manifest = path.join(record.base, 'manifest');
    fs.mkdirSync(manifest, { recursive: true });
    for (const file of ['package.json', lockfile, 'pnpm-workspace.yaml']) {
      const source = path.join(record.scratch, file);
      if (fs.existsSync(source)) fs.copyFileSync(source, path.join(manifest, file));
    }

    const create = await this.docker(['volume', 'create', volume], 60_000);
    if (create.exitCode !== 0) {
      const reason = `could not create the dependency volume: ${firstLine(create.stderr || create.stdout)}`;
      note(`deps cache unavailable: ${reason}`);
      return { state: 'none', volume, lockfile, manager, reason };
    }

    const seed = await this.docker(
      [
        'run',
        '--rm',
        '--network=bridge',
        '--init',
        '--memory',
        '1g',
        '--cpus',
        '1',
        '--volume',
        `${volume}:/deps`,
        '--volume',
        `${mountPath(manifest)}:/manifest:ro`,
        '--workdir',
        '/tmp',
        this.image,
        'sh',
        '-c',
        SEED_SCRIPTS[manager],
      ],
      this.depsTimeoutMs,
    );

    const durationMs = Date.now() - started;
    if (seed.exitCode !== 0) {
      const reason = `seeding failed (exit ${seed.exitCode}): ${tail(`${seed.stdout}\n${seed.stderr}`, 4)}`;
      note(`deps cache miss — ${reason}`);
      return { state: 'miss', volume, lockfile, manager, reason, durationMs };
    }

    this.seededVolumes.add(volume);
    note(`deps cache seeded: ${volume} in ${durationMs} ms`);
    return { state: 'miss', volume, lockfile, manager, durationMs };
  }

  private async volumeSeeded(volume: string): Promise<boolean> {
    if (this.seededVolumes.has(volume)) return true;

    const inspect = await this.docker(['volume', 'inspect', volume], 30_000);
    if (inspect.exitCode !== 0) return false;

    // The volume exists; it is only usable if a previous seeding actually
    // finished (an interrupted seed leaves an empty volume behind).
    const check = await this.docker(
      ['run', '--rm', '--network=none', '--volume', `${volume}:/deps:ro`, '--entrypoint', 'sh', this.image, '-c', `test -f /deps/${SEEDED_MARKER}`],
      120_000,
    );
    return check.exitCode === 0;
  }

  /** Map a host working directory inside the workspace to its container path. */
  private containerWorkdir(record: ActiveSandbox, cwd?: string): string {
    const host = path.resolve(cwd ?? record.scratch);
    const relative = path.relative(record.scratch, host);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
      throw new Error(`cwd ${host} is outside the sandbox workspace ${record.scratch}`);
    }
    if (relative === '') return CONTAINER_SCRATCH;
    return `${CONTAINER_SCRATCH}/${relative.split(path.sep).join('/')}`;
  }

  /**
   * Translate a command for the container.
   *
   * The verification loop picks a shell from the *host* platform; inside a
   * Linux container `cmd /c <script>` has to become `/bin/sh -c <script>`.
   */
  private containerCommand(command: string, args: string[]): { command: string; args: string[] } {
    const lower = command.toLowerCase();
    if ((lower === 'cmd' || lower === 'cmd.exe') && args[0]?.toLowerCase() === '/c') {
      return { command: '/bin/sh', args: ['-c', args.slice(1).join(' ')] };
    }
    if (path.isAbsolute(command)) {
      throw new Error(
        `the docker sandbox runs Linux containers: "${command}" is a host path; use the command name (for example "node") so it resolves inside the image`,
      );
    }
    if (command.startsWith('-')) {
      throw new Error(`refusing to run "${command}": a command name may not start with "-"`);
    }
    return { command, args };
  }

  async exec(handle: SandboxHandle, command: string, args: string[], options: ExecOptions = {}): Promise<ExecResult> {
    const record = this.active.get(handle.id);
    if (!record) throw new Error(`unknown sandbox handle ${handle.id} (already destroyed?)`);
    if (record.removed) {
      throw new Error(`sandbox ${handle.id} is gone: its container was removed after an earlier timeout; prepare a new sandbox`);
    }

    const workdir = this.containerWorkdir(record, options.cwd);
    const translated = this.containerCommand(command, args);
    const env = containerEnv(this.envOptions, options.env);
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;

    const argv = ['exec', '--workdir', workdir, ...envArgs(env), record.containerName, translated.command, ...translated.args];

    const result = await this.docker(argv, timeoutMs);

    // `runCommand` already killed the docker client; the process inside the
    // container must be removed explicitly (--init + `docker kill` covers the
    // whole process tree).
    if (result.timedOut) {
      record.removed = true;
      const removal = this.removeContainer(record.containerName);
      this.pendingRemovals.set(record.id, removal);
      void removal.finally(() => this.pendingRemovals.delete(record.id));
      return {
        exitCode: 124,
        stdout: result.stdout,
        stderr: `${result.stderr}\nthe command exceeded ${timeoutMs} ms; the sandbox container was killed and removed`.trim(),
        timedOut: true,
        durationMs: result.durationMs,
      };
    }

    return result;
  }

  private async removeContainer(name: string): Promise<void> {
    await this.docker(['kill', name], 30_000).catch(() => undefined);
    await this.docker(['rm', '--force', '--volumes', name], 60_000).catch(() => undefined);
  }

  /** Idempotent: removing an already-removed sandbox is not an error. */
  async destroy(handle: SandboxHandle): Promise<void> {
    const pending = this.pendingRemovals.get(handle.id);
    if (pending) await pending.catch(() => undefined);

    const record = this.active.get(handle.id);
    if (record) {
      this.active.delete(handle.id);
      record.removed = true;
      await this.removeContainer(record.containerName);
      if (record.keep) {
        this.log(`keeping the sandbox workspace ${record.base} for debugging (the container was still removed)`);
        return;
      }
      try {
        fs.rmSync(record.base, { recursive: true, force: true });
      } catch {
        /* best effort */
      }
      return;
    }

    // Unknown handle (for example a second `destroy`): best effort, and only
    // ever inside our own workspaces directory.
    const { workspaces } = this.resolve();
    const base = path.dirname(path.resolve(handle.rootDir));
    if (path.dirname(base) === path.resolve(workspaces)) {
      await this.removeContainer(`proofgate-sandbox-${path.basename(base)}`);
      if (!fs.existsSync(base)) return;
      try {
        fs.rmSync(base, { recursive: true, force: true });
      } catch {
        /* best effort */
      }
    }
  }

  /** Sandbox ids currently owned by this instance. */
  get activeSandboxes(): string[] {
    return [...this.active.keys()];
  }
}
