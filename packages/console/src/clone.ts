import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * Cloning a repository from a link.
 *
 * The console runs on the same machine as the user, so this is deliberately
 * narrow: only http(s) links to a short list of public hosts, no credentials in
 * the link, no other git transports, a shallow single-branch clone, a time
 * budget, and a size cap that is checked after the clone and enforced by
 * deleting the directory.
 */

/** Hosts a link may point at. Everything else is refused rather than fetched. */
export const CLONE_ALLOWED_HOSTS: readonly string[] = [
  'github.com',
  'gitlab.com',
  'bitbucket.org',
  'codeberg.org',
  'gitee.com',
  'git.sr.ht',
];

export const CLONE_TIMEOUT_MS = 120_000;
/** The clone is deleted when it turns out to be larger than this. */
export const CLONE_MAX_BYTES = 400 * 1024 * 1024;
/** Clones older than this are leftovers of an earlier run and are deleted. */
export const CLONE_STALE_AFTER_MS = 6 * 60 * 60_000;

const SEGMENT = /^[A-Za-z0-9._-]+$/u;
const MAX_PATH_SEGMENTS = 6;

/** Carries the HTTP status the route should answer with. */
export class CloneError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export interface RepoRef {
  /** The link as it is handed to `git clone`. */
  url: string;
  host: string;
  /** Everything before the repository name, e.g. `owner` or `group/subgroup`. */
  owner: string;
  name: string;
}

/**
 * Validates a repository link and returns its parts.
 *
 * Refused: anything that is not http(s), a link with a user name or password,
 * a non-default port, a query or fragment, a host that is not on the list, a
 * path that is not `owner/name` (nested groups allowed), and path segments
 * that could escape the destination directory.
 */
export function parseRepoUrl(raw: string, allowedHosts: readonly string[] = CLONE_ALLOWED_HOSTS): RepoRef {
  const input = typeof raw === 'string' ? raw.trim() : '';
  if (input.length === 0) throw new CloneError('a repository link is required', 400);
  if (input.length > 500) throw new CloneError('that link is too long', 400);
  if (!/^https?:\/\//iu.test(input)) throw new CloneError('only http(s) links are supported', 400);
  // `new URL()` silently collapses `/../`, so a traversing link would turn into a
  // different, valid-looking one. Refuse it instead of cloning something else.
  if (/(?:^|\/)\.\.(?:\/|$)/u.test(input) || /%2e/iu.test(input)) {
    throw new CloneError('the link contains characters that are not allowed in a path', 400);
  }

  let parsed: URL;
  try {
    parsed = new URL(input);
  } catch {
    throw new CloneError('that does not look like a link', 400);
  }

  if (parsed.username || parsed.password) throw new CloneError('links with a user name or password are refused', 400);
  if (parsed.port) throw new CloneError('links with a port are refused', 400);
  if (parsed.search || parsed.hash) throw new CloneError('links with a query or fragment are refused', 400);

  const host = parsed.hostname.toLowerCase().replace(/^www\./u, '');
  if (!allowedHosts.some((allowed) => allowed.toLowerCase() === host)) {
    throw new CloneError(`only these hosts can be cloned: ${allowedHosts.join(', ')}`, 400);
  }

  const segments = parsed.pathname
    .replace(/\/+$/u, '')
    .replace(/\.git$/iu, '')
    .split('/')
    .filter((segment) => segment.length > 0);

  if (segments.length < 2) throw new CloneError('the link needs an owner and a repository name', 400);
  if (segments.length > MAX_PATH_SEGMENTS) throw new CloneError('that link has too many path segments', 400);
  if (segments.some((segment) => segment === '.' || segment === '..' || !SEGMENT.test(segment))) {
    throw new CloneError('the link contains characters that are not allowed in a path', 400);
  }

  const name = segments[segments.length - 1] as string;
  return {
    url: `${parsed.protocol}//${parsed.host}/${segments.join('/')}`,
    host,
    owner: segments.slice(0, -1).join('/'),
    name,
  };
}

/**
 * The one line of `git`'s stderr worth showing. git prints progress first and
 * the reason last, so a `fatal:`/`error:` line wins, then the last line.
 */
export function gitFailureReason(stderr: string): string {
  const lines = stderr
    .split(/\r?\n/u)
    .map((line) => line.replace(/[\u0000-\u001f\u007f]/gu, ' ').trim())
    .filter((line) => line.length > 0);
  const reason = lines.find((line) => /^(fatal|error):/iu.test(line)) ?? lines[lines.length - 1] ?? '';
  return reason || 'git could not clone that repository';
}

export type GitRunner = (
  args: string[],
  options: { timeout: number; env: NodeJS.ProcessEnv },
) => Promise<{ stdout: string; stderr: string }>;

/** The arguments that keep the clone to one branch, one commit and two transports. */
export function cloneArguments(url: string, destination: string): string[] {
  return [
    '-c',
    'protocol.allow=never',
    '-c',
    'protocol.https.allow=always',
    '-c',
    'protocol.http.allow=always',
    '-c',
    'core.autocrlf=false',
    'clone',
    '--depth',
    '1',
    '--single-branch',
    '--no-tags',
    '--',
    url,
    destination,
  ];
}

/** `git` without a shell, with prompts disabled, so a private repo fails instead of hanging. */
export const runGit: GitRunner = (args, options) =>
  new Promise((resolve, reject) => {
    execFile(
      'git',
      args,
      { timeout: options.timeout, maxBuffer: 4 * 1024 * 1024, windowsHide: true, env: options.env },
      (error, stdout, stderr) => {
        if (!error) {
          resolve({ stdout: String(stdout), stderr: String(stderr) });
          return;
        }
        const failure = error as NodeJS.ErrnoException & { killed?: boolean };
        if (failure.code === 'ENOENT') {
          reject(new CloneError('git was not found on this machine — install Git to clone a repository', 500));
          return;
        }
        if (failure.killed) {
          reject(new CloneError('the clone took too long and was stopped', 504));
          return;
        }
        reject(new CloneError(gitFailureReason(String(stderr)), 502));
      },
    );
  });

export interface CloneResult {
  /** The directory to scan. */
  rootDir: string;
  url: string;
  host: string;
  owner: string;
  name: string;
  branch: string | null;
  commit: string | null;
  bytes: number;
  files: number;
}

export interface CloneOptions {
  /** Where clones are written; defaults to a directory under the OS temp dir. */
  baseDir?: string;
  /** Test seam: replaces the real `git`. */
  runGit?: GitRunner;
  timeoutMs?: number;
  maxBytes?: number;
}

async function measure(directory: string): Promise<{ bytes: number; files: number }> {
  let bytes = 0;
  let files = 0;
  const queue = [directory];

  while (queue.length > 0) {
    const current = queue.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = await fs.promises.readdir(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        queue.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      files += 1;
      try {
        bytes += (await fs.promises.stat(full)).size;
      } catch {
        /* the file went away while we were looking */
      }
    }
  }
  return { bytes, files };
}

function sweepStale(baseDir: string): void {
  try {
    const cutoff = Date.now() - CLONE_STALE_AFTER_MS;
    for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const target = path.join(baseDir, entry.name);
      try {
        if (fs.statSync(target).mtimeMs < cutoff) fs.rmSync(target, { recursive: true, force: true });
      } catch {
        /* someone else's clone, or already gone */
      }
    }
  } catch {
    /* a listing failure is not fatal */
  }
}

/**
 * Clones a public repository into a temporary directory and returns the
 * directory to scan. A failed, timed-out or oversized clone leaves nothing
 * behind.
 */
export async function cloneRepository(rawUrl: string, options: CloneOptions = {}): Promise<CloneResult> {
  const repo = parseRepoUrl(rawUrl);
  const baseDir = options.baseDir ?? path.join(os.tmpdir(), 'proofgate-console-clones');
  fs.mkdirSync(baseDir, { recursive: true });
  sweepStale(baseDir);

  const rootDir = path.join(baseDir, `${randomUUID()}-${repo.name}`);
  const run = options.runGit ?? runGit;
  const timeout = options.timeoutMs ?? CLONE_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? CLONE_MAX_BYTES;
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: 'echo',
    GIT_LFS_SKIP_SMUDGE: '1',
  };

  try {
    await run(cloneArguments(repo.url, rootDir), { timeout, env });

    if (!fs.existsSync(rootDir)) throw new CloneError('git reported success but wrote nothing', 502);

    const { bytes, files } = await measure(rootDir);
    if (bytes > maxBytes) {
      throw new CloneError(`that repository is larger than ${Math.round(maxBytes / (1024 * 1024))} MB`, 413);
    }

    const details = await run(['-C', rootDir, 'rev-parse', '--abbrev-ref', 'HEAD'], { timeout: 15_000, env }).catch(
      () => null,
    );
    const commit = await run(['-C', rootDir, 'rev-parse', 'HEAD'], { timeout: 15_000, env }).catch(() => null);

    return {
      rootDir,
      url: repo.url,
      host: repo.host,
      owner: repo.owner,
      name: repo.name,
      branch: details ? details.stdout.trim() || null : null,
      commit: commit ? commit.stdout.trim() || null : null,
      bytes,
      files,
    };
  } catch (error) {
    fs.rmSync(rootDir, { recursive: true, force: true });
    throw error;
  }
}
