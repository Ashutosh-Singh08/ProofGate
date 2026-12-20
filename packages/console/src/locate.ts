import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveUploadPath } from './upload';

/** Bytes of each fingerprint file that are compared as hex. */
export const LOCATE_HEAD_BYTES = 1024;
/** How many files of a chosen folder may be sent as its fingerprint. */
export const LOCATE_MAX_SAMPLES = 20;
/** How many of the chosen folder's files may be listed as extra evidence. */
export const LOCATE_MAX_LISTED_FILES = 500;

/** Search limits: a locate request must never stall the console for long. */
export const LOCATE_MAX_DEPTH = 6;
export const LOCATE_MAX_ENTRIES = 300_000;
export const LOCATE_TIME_BUDGET_MS = 8_000;
/** How long the search keeps looking for a second match after it found one. */
export const LOCATE_AMBIGUITY_WINDOW_MS = 1_200;

export interface LocateSample {
  /** Path relative to the chosen folder, as the browser reports it. */
  path: string;
  size: number;
  /** Hex of the first `LOCATE_HEAD_BYTES` bytes; optional but much stronger. */
  head?: string;
}

export interface LocateFile {
  path: string;
  size: number;
}

export interface LocateRequest {
  kind: 'folder' | 'file';
  /** Folder name, or file name, exactly as the browser picker reported it. */
  name: string;
  /** For a file: its size. */
  size?: number;
  /** For a file: hex of the first `LOCATE_HEAD_BYTES` bytes. */
  head?: string;
  /** For a folder: files that must all exist, with those sizes and heads. */
  samples?: LocateSample[];
  /** For a folder: further files that must exist with these sizes. */
  entries?: LocateFile[];
}

export interface LocateResult {
  status: 'found' | 'not-found' | 'ambiguous' | 'gave-up';
  /** The matched path (folder, or the file for `kind: 'file'`). */
  path?: string;
  /** The directory to scan: the folder, or the folder containing the file. */
  folder?: string;
  /** Every verified match, capped, so an ambiguous answer can be shown. */
  candidates?: string[];
  /** False when the budget ran out before the search was finished. */
  complete: boolean;
  /** Directories and files looked at. */
  visited: number;
}

export class LocateError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/** Directories that are large, private or irrelevant; they are not descended into. */
const SKIP_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  '.pnpm-store',
  '.npm',
  '.cache',
  'appdata',
  'windows',
  'program files',
  'program files (x86)',
  '$recycle.bin',
  'system volume information',
  'proc',
  'sys',
  'dev',
  'library',
]);

function sameName(a: string, b: string): boolean {
  return process.platform === 'linux' ? a === b : a.toLowerCase() === b.toLowerCase();
}

/** Where a chosen folder or file is most likely to live. */
export function searchRoots(extra: string[] = []): string[] {
  const roots = new Set<string>();
  const add = (candidate: string): void => {
    if (!candidate) return;
    roots.add(path.resolve(candidate));
  };

  for (const candidate of extra) add(candidate);
  add(process.cwd());
  const home = os.homedir();
  add(home);
  for (const name of ['Desktop', 'Documents', 'Downloads', 'OneDrive', 'Projects', 'repos', 'src', 'code', 'dev']) {
    add(path.join(home, name));
  }
  if (process.platform === 'win32') {
    for (const letter of 'CDEFGHIJKLMNOPQRSTUVWXYZ') {
      const drive = `${letter}:\\`;
      try {
        if (fs.existsSync(drive)) roots.add(drive);
      } catch {
        /* not readable: skip it */
      }
    }
  } else {
    add('/');
    add('/home');
    add('/srv');
    add('/var/www');
    add('/opt');
  }

  return [...roots].filter((root) => {
    try {
      return fs.statSync(root).isDirectory();
    } catch {
      return false;
    }
  });
}

export function validateLocateRequest(request: LocateRequest): void {
  if (request.kind !== 'folder' && request.kind !== 'file') {
    throw new LocateError('kind must be folder or file', 400);
  }
  if (typeof request.name !== 'string' || request.name.length === 0 || request.name.length > 255) {
    throw new LocateError('name is required', 400);
  }
  if (request.name.includes('/') || request.name.includes('\\') || request.name === '.' || request.name === '..') {
    throw new LocateError('name must be a single path segment', 400);
  }
  if (request.kind === 'folder') {
    if (request.samples !== undefined && !Array.isArray(request.samples)) {
      throw new LocateError('samples must be a list', 400);
    }
    if (request.entries !== undefined && !Array.isArray(request.entries)) {
      throw new LocateError('listed files must be a list', 400);
    }
    const samples = request.samples ?? [];
    if (samples.length === 0) throw new LocateError('a folder needs at least one sample file', 400);
    if (samples.length > LOCATE_MAX_SAMPLES) throw new LocateError('too many samples', 400);
    for (const sample of samples) {
      if (typeof sample?.path !== 'string' || typeof sample?.size !== 'number') {
        throw new LocateError('each sample needs a path and a size', 400);
      }
      if (sample.head !== undefined && sample.head.length > LOCATE_HEAD_BYTES * 2) {
        throw new LocateError('sample head is too long', 400);
      }
    }
    const entries = request.entries ?? [];
    if (entries.length > LOCATE_MAX_LISTED_FILES) throw new LocateError('too many listed files', 400);
    for (const entry of entries) {
      if (typeof entry?.path !== 'string' || typeof entry?.size !== 'number') {
        throw new LocateError('each listed file needs a path and a size', 400);
      }
    }
  }
}

/** Case-insensitive check that is exact on Linux. */
function headMatches(actual: string, expected: string | undefined): boolean {
  if (expected === undefined) return true;
  return sameName(actual, expected);
}

async function readHead(file: string): Promise<string | null> {
  let handle: fs.promises.FileHandle | undefined;
  try {
    handle = await fs.promises.open(file, 'r');
    const buffer = Buffer.alloc(LOCATE_HEAD_BYTES);
    const { bytesRead } = await handle.read(buffer, 0, LOCATE_HEAD_BYTES, 0);
    return buffer.subarray(0, bytesRead).toString('hex');
  } catch {
    return null;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

async function folderMatches(
  candidate: string,
  samples: LocateSample[],
  entries: LocateFile[],
): Promise<boolean> {
  for (const entry of entries) {
    const target = resolveUploadPath(candidate, entry.path);
    if (!target) return false;
    const stat = await fs.promises.stat(target).catch(() => null);
    if (!stat || !stat.isFile() || stat.size !== entry.size) return false;
  }
  for (const sample of samples) {
    const target = resolveUploadPath(candidate, sample.path);
    if (!target) return false;
    const stat = await fs.promises.stat(target).catch(() => null);
    if (!stat || !stat.isFile() || stat.size !== sample.size) return false;
    if (sample.head !== undefined) {
      const head = await readHead(target);
      if (head === null || !headMatches(head, sample.head)) return false;
    }
  }
  return true;
}

async function fileMatches(candidate: string, request: LocateRequest): Promise<boolean> {
  const stat = await fs.promises.stat(candidate).catch(() => null);
  if (!stat || !stat.isFile()) return false;
  if (request.size !== undefined && stat.size !== request.size) return false;
  if (request.head !== undefined) {
    const head = await readHead(candidate);
    if (head === null || !headMatches(head, request.head)) return false;
  }
  return true;
}

/**
 * Finds the real path behind a browser picker selection.
 *
 * A browser refuses to tell a page where a file lives, so the console hands us
 * a name plus a fingerprint — for a folder, real files inside it with their
 * sizes and first bytes — and we look for a directory that satisfies every
 * sample. A candidate that matches is not a guess: it is proven by content.
 * Two matches are refused as ambiguous rather than picked from.
 */
export interface LocateOptions {
  /** Roots to search in addition to the usual ones. */
  extraRoots?: string[];
  /** Search only `extraRoots`; used by tests and by a caller that knows better. */
  restrictToRoots?: boolean;
}

export async function locate(request: LocateRequest, options: LocateOptions = {}): Promise<LocateResult> {
  validateLocateRequest(request);
  const samples = request.samples ?? [];
  const entries = request.entries ?? [];
  const started = Date.now();
  const verified = new Set<string>();
  let visited = 0;
  let complete = true;
  let sinceYield = 0;
  let firstMatchAt: number | null = null;

  const roots = options.restrictToRoots
    ? (options.extraRoots ?? []).map((root) => path.resolve(root))
    : searchRoots(options.extraRoots ?? []);
  const queue: Array<{ dir: string; depth: number }> = roots.map((dir) => ({ dir, depth: 0 }));
  const seen = new Set<string>(queue.map((item) => item.dir));

  while (queue.length > 0) {
    const { dir, depth } = queue.shift() as { dir: string; depth: number };

    let dirents: fs.Dirent[];
    try {
      dirents = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch {
      continue; // not ours to read
    }

    for (const entry of dirents) {
      visited += 1;
      sinceYield += 1;
      const full = path.join(dir, entry.name);

      if (entry.isDirectory()) {
        if (request.kind === 'folder' && sameName(entry.name, request.name)) {
          if (await folderMatches(full, samples, entries)) verified.add(full);
        }
        if (depth + 1 <= LOCATE_MAX_DEPTH && !SKIP_DIRECTORIES.has(entry.name.toLowerCase())) {
          const resolved = path.resolve(full);
          if (!seen.has(resolved)) {
            seen.add(resolved);
            queue.push({ dir: resolved, depth: depth + 1 });
          }
        }
      } else if (entry.isFile() && request.kind === 'file' && sameName(entry.name, request.name)) {
        const candidate = path.resolve(full);
        if (await fileMatches(candidate, request)) verified.add(candidate);
      }

      if (verified.size > 0 && firstMatchAt === null) firstMatchAt = Date.now();

      if (verified.size > 1) {
        // Already ambiguous: a full walk cannot change the answer.
        return {
          status: 'ambiguous',
          candidates: [...verified].slice(0, 5),
          complete: false,
          visited,
        };
      }
      if (visited > LOCATE_MAX_ENTRIES || Date.now() - started > LOCATE_TIME_BUDGET_MS) {
        complete = false;
        queue.length = 0;
        break;
      }
      if (firstMatchAt !== null && Date.now() - firstMatchAt > LOCATE_AMBIGUITY_WINDOW_MS) {
        // One match is proven; a longer crawl only searches for a duplicate copy.
        // The answer says `complete: false` because uniqueness was not established.
        complete = false;
        queue.length = 0;
        break;
      }
      if (sinceYield >= 250) {
        sinceYield = 0;
        await new Promise((resolve) => setImmediate(resolve));
      }
    }
    if (!complete) break;
  }

  if (verified.size === 1) {
    const found = [...verified][0] as string;
    return {
      status: 'found',
      path: found,
      folder: request.kind === 'file' ? path.dirname(found) : found,
      complete,
      visited,
    };
  }
  if (verified.size > 1) {
    return { status: 'ambiguous', candidates: [...verified].slice(0, 5), complete, visited };
  }
  if (!complete) return { status: 'gave-up', complete, visited };
  return { status: 'not-found', complete, visited };
}
