import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Limits that keep a stray upload from filling the disk or the scanner's memory. */
export const MAX_UPLOAD_FILE_BYTES = 10 * 1024 * 1024;
export const MAX_UPLOAD_TOTAL_BYTES = 300 * 1024 * 1024;
export const MAX_UPLOAD_FILES = 20_000;
/** Deep enough for any repository, shallow enough to stop pathological nesting. */
export const MAX_UPLOAD_DEPTH = 25;

export interface SkippedFile {
  path: string;
  reason: string;
}

export interface UploadSession {
  id: string;
  root: string;
  files: number;
  bytes: number;
  skipped: SkippedFile[];
  committed: boolean;
}

export interface UploadSummary {
  rootDir: string;
  files: number;
  bytes: number;
  skipped: SkippedFile[];
}

/** Carries the HTTP status the route should answer with. */
export class UploadError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/**
 * Absolute path for a client-supplied relative path, or `null` when the path
 * must be refused.
 *
 * A browser can send anything, so this is the only thing standing between an
 * upload and the rest of the filesystem: no absolute paths, no drive letters,
 * no `..`, no NUL bytes, bounded depth, and the result must still be inside the
 * session's own directory.
 */
export function resolveUploadPath(root: string, relative: string): string | null {
  if (relative.length === 0 || relative.includes('\u0000')) return null;

  const normalized = relative.replace(/\\/gu, '/');
  if (normalized.startsWith('/')) return null;
  if (/^[A-Za-z]:/u.test(normalized)) return null;

  const parts = normalized.split('/').filter((part) => part.length > 0);
  if (parts.length === 0 || parts.length > MAX_UPLOAD_DEPTH) return null;
  if (parts.some((part) => part === '.' || part === '..')) return null;

  const resolvedRoot = path.resolve(root);
  const absolute = path.resolve(resolvedRoot, ...parts);
  if (!absolute.startsWith(`${resolvedRoot}${path.sep}`)) return null;
  return absolute;
}

export interface UploadStore {
  start(): UploadSession;
  get(id: string): UploadSession | undefined;
  write(id: string, relative: string, body: Buffer): { bytes: number; files: number };
  commit(id: string): UploadSummary;
  remove(id: string): boolean;
  readonly baseDir: string;
}

/** Uploads older than this are leftovers of an earlier run and are deleted. */
const STALE_AFTER_MS = 6 * 60 * 60_000;

/**
 * Uploads live in a temporary directory: they are a transport for a scan, not
 * a place to keep files, and the console never writes into a user's repository.
 */
export function createUploadStore(
  baseDir: string = path.join(os.tmpdir(), 'proofgate-console-uploads'),
): UploadStore {
  const sessions = new Map<string, UploadSession>();
  fs.mkdirSync(baseDir, { recursive: true });

  // Best effort: another console instance may own the other directories.
  try {
    const cutoff = Date.now() - STALE_AFTER_MS;
    for (const entry of fs.readdirSync(baseDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const target = path.join(baseDir, entry.name);
      try {
        if (fs.statSync(target).mtimeMs < cutoff) fs.rmSync(target, { recursive: true, force: true });
      } catch {
        /* someone else's upload, or already gone */
      }
    }
  } catch {
    /* the directory was created above; a listing failure is not fatal */
  }

  function remove(id: string): boolean {
    const session = sessions.get(id);
    if (!session) return false;
    sessions.delete(id);
    fs.rmSync(session.root, { recursive: true, force: true });
    return true;
  }

  return {
    baseDir,

    start(): UploadSession {
      const id = randomUUID();
      const root = path.join(baseDir, id);
      fs.mkdirSync(root, { recursive: true });
      const session: UploadSession = { id, root, files: 0, bytes: 0, skipped: [], committed: false };
      sessions.set(id, session);
      return session;
    },

    get(id: string): UploadSession | undefined {
      return sessions.get(id);
    },

    write(id: string, relative: string, body: Buffer): { bytes: number; files: number } {
      const session = sessions.get(id);
      if (!session) throw new UploadError('unknown upload session', 404);
      if (session.committed) throw new UploadError('upload session is already closed', 409);

      const absolute = resolveUploadPath(session.root, relative);
      if (!absolute) throw new UploadError(`refused path: ${relative}`, 400);
      if (body.byteLength > MAX_UPLOAD_FILE_BYTES) {
        throw new UploadError(`file larger than ${MAX_UPLOAD_FILE_BYTES} bytes: ${relative}`, 413);
      }
      if (session.files + 1 > MAX_UPLOAD_FILES) {
        throw new UploadError(`more than ${MAX_UPLOAD_FILES} files`, 413);
      }
      if (session.bytes + body.byteLength > MAX_UPLOAD_TOTAL_BYTES) {
        throw new UploadError(`more than ${MAX_UPLOAD_TOTAL_BYTES} bytes`, 413);
      }

      fs.mkdirSync(path.dirname(absolute), { recursive: true });
      fs.writeFileSync(absolute, body);
      session.files += 1;
      session.bytes += body.byteLength;
      return { bytes: session.bytes, files: session.files };
    },

    commit(id: string): UploadSummary {
      const session = sessions.get(id);
      if (!session) throw new UploadError('unknown upload session', 404);
      if (session.files === 0) throw new UploadError('no files were uploaded', 400);
      session.committed = true;
      return { rootDir: session.root, files: session.files, bytes: session.bytes, skipped: session.skipped };
    },

    remove,
  };
}
