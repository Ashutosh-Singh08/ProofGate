import fs from 'node:fs';
import path from 'node:path';

/**
 * Reading a repository's file list and file contents for the console's files
 * view. Everything here is a read-only view of a directory the user pointed
 * the console at; nothing is written.
 */

/** Directories that only add noise (or are enormous) to a file tree. */
export const TREE_SKIP_DIRECTORIES: readonly string[] = [
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.pnpm-store',
  '.yarn',
  '.next',
  '.turbo',
  '.nuxt',
  '.cache',
  'dist',
  'build',
  'out',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
];

export const TREE_MAX_ENTRIES = 5_000;
export const TREE_MAX_DEPTH = 12;
export const FILE_VIEW_MAX_BYTES = 512 * 1024;

export interface TreeFile {
  /** Path relative to the root, POSIX separators. */
  path: string;
  size: number;
}

export interface TreeResult {
  root: string;
  files: TreeFile[];
  /** True when the walk hit the entry cap and stopped early. */
  truncated: boolean;
}

export class FilesError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/**
 * Every file under `root`, sorted, ignoring the usual noise directories.
 *
 * Hidden entries other than `.git`-like directories are kept: a repository's
 * `.env` or `.github` folder is part of its structure.
 */
export function listFiles(
  requestedRoot: string,
  options: { maxEntries?: number; maxDepth?: number } = {},
): TreeResult {
  const root = path.resolve(requestedRoot);
  const maxEntries = options.maxEntries ?? TREE_MAX_ENTRIES;
  const maxDepth = options.maxDepth ?? TREE_MAX_DEPTH;

  if (!fs.existsSync(root)) throw new FilesError(`not found: ${root}`, 404);
  if (!fs.statSync(root).isDirectory()) throw new FilesError(`not a directory: ${root}`, 400);

  const files: TreeFile[] = [];
  const queue: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];
  let truncated = false;

  while (queue.length > 0) {
    const { dir, depth } = queue.pop() as { dir: string; depth: number };
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue; // not ours to read
    }

    for (const entry of entries) {
      if (files.length >= maxEntries) {
        truncated = true;
        queue.length = 0;
        break;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (depth + 1 > maxDepth) continue;
        if (TREE_SKIP_DIRECTORIES.includes(entry.name.toLowerCase())) continue;
        queue.push({ dir: full, depth: depth + 1 });
        continue;
      }
      if (!entry.isFile()) continue;
      let size = 0;
      try {
        size = fs.statSync(full).size;
      } catch {
        continue;
      }
      files.push({ path: path.relative(root, full).split(path.sep).join('/'), size });
    }
  }

  files.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
  return { root, files, truncated };
}

export interface FileView {
  path: string;
  /** Path relative to `root`, POSIX separators, when a root was given. */
  relative: string | null;
  size: number;
  /** True when the file is larger than the cap and was not read. */
  truncated: boolean;
  /** True for a file that is not text (it contains a NUL byte). */
  binary: boolean;
  content: string;
  lines: number;
}

/**
 * One text file for the viewer. A file outside `root` is refused, as is one
 * that is too large or is not text — the viewer never tries to render binary.
 */
export function readFileForView(requestedPath: string, root?: string): FileView {
  const absolute = path.resolve(requestedPath);

  if (!fs.existsSync(absolute)) throw new FilesError(`not found: ${absolute}`, 404);
  if (!fs.statSync(absolute).isFile()) throw new FilesError(`not a file: ${absolute}`, 400);

  const resolvedRoot = root ? path.resolve(root) : null;
  let relative: string | null = null;
  if (resolvedRoot) {
    if (absolute !== resolvedRoot && !absolute.startsWith(`${resolvedRoot}${path.sep}`)) {
      throw new FilesError('that file is outside the scanned repository', 403);
    }
    relative = path.relative(resolvedRoot, absolute).split(path.sep).join('/');
  }

  const size = fs.statSync(absolute).size;
  if (size > FILE_VIEW_MAX_BYTES) {
    return { path: absolute, relative, size, truncated: true, binary: false, content: '', lines: 0 };
  }

  const buffer = fs.readFileSync(absolute);
  if (buffer.includes(0)) {
    return { path: absolute, relative, size, truncated: false, binary: true, content: '', lines: 0 };
  }

  const content = buffer.toString('utf8');
  return {
    path: absolute,
    relative,
    size,
    truncated: false,
    binary: false,
    content,
    lines: content.length === 0 ? 0 : content.split('\n').length,
  };
}
