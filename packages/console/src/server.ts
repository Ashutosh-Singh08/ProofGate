import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { locate, LocateError, type LocateRequest } from './locate';
import { cloneRepository, CloneError, type GitRunner } from './clone';
import { listFiles, readFileForView, FilesError } from './files';
import { createHistoryStore, diffScans, HistoryError, type HistoryStore } from './history';
import { recordDecision, DecideError } from './decide';
import { createUploadStore, MAX_UPLOAD_FILE_BYTES, UploadError, type UploadStore } from './upload';
import { ALL_RULES, analyze, toMarkdown, toSarifJson } from '@proofgate/core';
import type { ScanMode } from '@proofgate/types';

export interface ConsoleOptions {
  /** Directory shown by default in the UI. */
  defaultRoot?: string;
  /** Quick-pick directories offered in the UI. */
  fixtures?: string[];
  /** Directory containing the static assets (defaults to `<package>/public`). */
  publicDir?: string;
  /** Upload workspace; defaults to a temporary directory under the OS temp dir. */
  uploads?: UploadStore;
  /** Restrict `POST /api/locate` to these roots; tests use it, the UI never does. */
  locateRoots?: string[];
  /** Where `POST /api/clone` writes clones; defaults to a directory under the OS temp dir. */
  cloneBaseDir?: string;
  /** Test seam: replaces the real `git` for `POST /api/clone`. */
  cloneGit?: GitRunner;
  /** Where scans are saved; defaults to `~/.proofgate/console-scans`. */
  history?: HistoryStore;

  /**
   * Hosted mode: the console runs on a public server instead of the visitor's
   * machine.
   *
   * Only what the visitor brought is reachable: a folder they uploaded or a
   * public repository they asked to clone, both in a temporary directory that
   * belongs to their session. The routes that look at the server's own disk
   * (`/api/browse`, `/api/locate`, `/api/tree` and `/api/file` outside a
   * session root, `/api/decide`) are refused, saved scans are kept per
   * session, and every route except `/api/health`, `/api/meta` and
   * `/api/session` needs a session.
   */
  hosted?: boolean;
  /** Shared access token; required in hosted mode. */
  token?: string;
  /** Base directory for the per-session scan stores (hosted mode). */
  historyBaseDir?: string;
  /** Scans that may run at the same time in hosted mode (default 1). */
  maxConcurrentScans?: number;
  /** Scans one session may run per hour in hosted mode (default 30). */
  scansPerHour?: number;
  /** Hosted mode: an upload or a clone is deleted this long after it arrives (default 6 hours). */
  rootRetentionMs?: number;
  /** Hosted mode: a session is dropped this long after it was opened (default 24 hours). */
  sessionTtlMs?: number;
  /** Hosted mode: how often the reaper runs (default 5 minutes). */
  sweepIntervalMs?: number;
}

const MAX_BODY_BYTES = 64 * 1024;
/** A locate request carries up to 20 fingerprints of 1 KiB, each as hex. */
const MAX_LOCATE_BODY_BYTES = 1024 * 1024;

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.svg': 'image/svg+xml',
};

function sendJson(response: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  response.end(body);
}

/**
 * The answer to a lookup or a clone is a path on this machine, so only the
 * console's own page may ask for it.
 */
function originAllowed(request: http.IncomingMessage): boolean {
  const origin = request.headers.origin;
  const host = request.headers.host;
  if (!origin || !host) return true;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

function readBody(request: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;

    request.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('request body too large'));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    request.on('error', reject);
  });
}

/**
 * Binary body with a hard cap.
 *
 * An oversized upload is drained rather than killed, so the browser receives
 * the 413 instead of a connection reset; a body that keeps growing past the
 * drain limit is destroyed, because at that point it is abuse.
 */
function readBuffer(request: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  const drainLimit = maxBytes * 4 + 1024 * 1024;
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;

    request.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
      } else if (!tooLarge) {
        chunks.push(chunk);
      }
      if (size > drainLimit) {
        reject(new UploadError(`file larger than ${maxBytes} bytes`, 413));
        request.destroy();
      }
    });
    request.on('end', () => {
      if (tooLarge) reject(new UploadError(`file larger than ${maxBytes} bytes`, 413));
      else resolve(Buffer.concat(chunks));
    });
    request.on('error', reject);
  });
}

function resolveInside(baseDir: string, requestPath: string): string | null {
  const decoded = decodeURIComponent(requestPath);
  const relative = decoded === '/' || decoded === '' ? 'index.html' : decoded.replace(/^\/+/, '');
  const absolute = path.resolve(baseDir, relative);
  const normalizedBase = path.resolve(baseDir);
  if (absolute !== normalizedBase && !absolute.startsWith(`${normalizedBase}${path.sep}`)) {
    return null;
  }
  return absolute;
}

/** One entry of a directory listing served by `GET /api/browse`. */
export interface BrowseEntry {
  name: string;
  path: string;
}

export interface BrowseResponse {
  /** Absolute path of the directory that was listed. */
  path: string;
  /** Absolute path of its parent, or `null` for a filesystem root. */
  parent: string | null;
  /** Sub-directories only, sorted case-insensitively by name. */
  directories: BrowseEntry[];
  /** True when the listing was cut off at `MAX_BROWSE_ENTRIES`. */
  truncated: boolean;
}

/** A directory with thousands of sub-folders must not stall the browser. */
const MAX_BROWSE_ENTRIES = 500;

/**
 * List the sub-directories of `target`.
 *
 * Files are deliberately not listed: the console only ever needs a directory
 * to scan, and a folder-only listing keeps the picker readable.
 */
export function listDirectories(target: string): BrowseResponse {
  const absolute = path.resolve(target);
  const parentDir = path.dirname(absolute);

  const entries = fs.readdirSync(absolute, { withFileTypes: true });
  const directories: BrowseEntry[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    directories.push({ name: entry.name, path: path.join(absolute, entry.name) });
  }
  directories.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));

  return {
    path: absolute,
    parent: parentDir === absolute ? null : parentDir,
    directories: directories.slice(0, MAX_BROWSE_ENTRIES),
    truncated: directories.length > MAX_BROWSE_ENTRIES,
  };
}

export interface ScanRequest {
  rootDir: string;
  mode?: ScanMode;
  baseRef?: string;
  headRef?: string;
  onlyRules?: string[];
  maxFiles?: number;
  maxDepth?: number;
}

/** A request option the console refuses; the route answers `400`. */
class OptionError extends Error {}

/**
 * A whole number in `[1, max]`; `undefined` when the caller left the key out.
 *
 * An explicit `null` is refused rather than read as "not set", so a request
 * that says something about the option is never silently ignored.
 */
function boundedInteger(value: unknown, name: string, max: number): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > max) {
    throw new OptionError(`${name} must be a whole number between 1 and ${max}`);
  }
  return value;
}

/** Plain ref syntax only: no leading `-` (git would read it as an option) and no `..`. */
const REF_PATTERN = /^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/@^~-]{0,199}$/u;

/**
 * A git ref that is safe to hand to `git diff <base>...<head>`.
 *
 * Refs reach git as one argv element and never through a shell, but a value
 * starting with `-` would still be read as an option, so it is refused here
 * along with anything that is not plain ref syntax.
 */
function checkedRef(value: unknown, name: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !REF_PATTERN.test(value)) {
    throw new OptionError(`${name} is not a plain git ref`);
  }
  return value;
}

/* --------------------------------------------------------------- hosted */

/** Cookie that carries the hosted session. */
const SESSION_COOKIE = 'pg_console_sid';
const SESSION_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
/** Live sessions kept; the oldest is dropped beyond this. */
const MAX_SESSIONS = 500;
/** Routes that answer without a session, so the page itself can load. */
const PUBLIC_ROUTES = new Set(['/api/health', '/api/meta', '/api/session']);
/** Hosted mode: how long an upload or a clone stays on the server. */
const DEFAULT_ROOT_RETENTION_MS = 6 * 60 * 60_000;
/** Hosted mode: how long a session lives; the cookie carries the same age. */
const DEFAULT_SESSION_TTL_MS = 24 * 60 * 60_000;
/** Hosted mode: how often the reaper looks for what it should delete. */
const DEFAULT_SWEEP_INTERVAL_MS = 5 * 60_000;

/** A directory a hosted session brought to the server. */
interface HostedRoot {
  sid: string;
  kind: 'upload' | 'clone';
  label: string;
  createdAt: number;
}

interface HostedSession {
  id: string;
  createdAt: number;
  /** Scan start times inside the last hour, for the rate limit. */
  scans: number[];
}

function readCookie(request: http.IncomingMessage, name: string): string | null {
  const header = request.headers.cookie;
  if (!header) return null;
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

/** Constant-time comparison of two secrets of any length. */
function secretMatches(expected: string, given: string): boolean {
  const a = createHash('sha256').update(expected).digest();
  const b = createHash('sha256').update(given).digest();
  return timingSafeEqual(a, b);
}

function sessionCookie(id: string, request: http.IncomingMessage, maxAge: number): string {
  const forwarded = request.headers['x-forwarded-proto'];
  const secure = forwarded === 'https' || (request.socket as { encrypted?: boolean }).encrypted === true;
  return [
    `${SESSION_COOKIE}=${encodeURIComponent(id)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAge}`,
    secure ? 'Secure' : '',
  ]
    .filter((part) => part.length > 0)
    .join('; ');
}

/**
 * Tiny HTTP server for the local console.
 *
 * Binds to 127.0.0.1 only. It exposes the *real* engine — the UI is a view,
 * it never computes findings itself.
 */
export function createConsoleServer(options: ConsoleOptions = {}): http.Server {
  const hosted = options.hosted === true;
  if (hosted && (!options.token || options.token.trim().length === 0)) {
    throw new Error('hosted mode needs an access token (PROOFGATE_CONSOLE_TOKEN)');
  }
  const token = options.token ?? '';
  const maxConcurrentScans = Math.max(1, options.maxConcurrentScans ?? 1);
  const scansPerHour = Math.max(1, options.scansPerHour ?? 30);
  const rootRetentionMs = Math.max(0, options.rootRetentionMs ?? DEFAULT_ROOT_RETENTION_MS);
  const sessionTtlMs = Math.max(0, options.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS);
  const sweepIntervalMs = Math.max(0, options.sweepIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS);
  const historyBaseDir = options.historyBaseDir ?? path.join(os.tmpdir(), 'proofgate-console-scans');

  const defaultRoot = hosted ? null : (options.defaultRoot ?? process.cwd());
  const fixtures = hosted ? [] : (options.fixtures ?? []);
  const publicDir = options.publicDir ?? path.resolve(__dirname, '..', 'public');
  const uploads = options.uploads ?? createUploadStore();
  /** Local mode keeps every scan in one store; hosted mode gives each session its own. */
  const localHistory = hosted ? null : (options.history ?? createHistoryStore());

  const sessions = new Map<string, HostedSession>();
  const sessionStores = new Map<string, HistoryStore>();
  const roots = new Map<string, HostedRoot>();
  let runningScans = 0;

  function sessionOf(request: http.IncomingMessage): HostedSession | null {
    if (!hosted) return null;
    const id = readCookie(request, SESSION_COOKIE);
    if (!id || !SESSION_PATTERN.test(id)) return null;
    return sessions.get(id) ?? null;
  }

  function requireSession(request: http.IncomingMessage, response: http.ServerResponse): HostedSession | null {
    const session = sessionOf(request);
    if (!session) {
      sendJson(response, 401, { error: 'sign in with the access token to use the hosted console' });
      return null;
    }
    return session;
  }

  function historyOf(session: HostedSession | null): HistoryStore {
    if (!hosted) return localHistory as HistoryStore;
    if (!session) throw new HistoryError('no session', 401);
    let store = sessionStores.get(session.id);
    if (!store) {
      store = createHistoryStore(path.join(historyBaseDir, session.id));
      sessionStores.set(session.id, store);
    }
    return store;
  }

  function registerRoot(rootDir: string, session: HostedSession | null, kind: HostedRoot['kind'], label: string): void {
    if (!hosted || !session) return;
    roots.set(path.resolve(rootDir), { sid: session.id, kind, label, createdAt: Date.now() });
  }

  /** Hosted mode: the directory has to be one this session uploaded or cloned. */
  function ownsRoot(rootDir: string, session: HostedSession | null): boolean {
    const entry = roots.get(path.resolve(rootDir));
    return Boolean(session && entry && entry.sid === session.id);
  }

  /**
   * Hosted mode: ends a session and takes with it everything that session
   * brought — the directories it uploaded or cloned and the scans it saved.
   */
  function dropSession(id: string): void {
    sessions.delete(id);
    sessionStores.delete(id);

    for (const [rootDir, entry] of [...roots.entries()]) {
      if (entry.sid !== id) continue;
      roots.delete(rootDir);
      try {
        fs.rmSync(rootDir, { recursive: true, force: true });
      } catch {
        /* already gone */
      }
    }

    try {
      fs.rmSync(path.join(historyBaseDir, id), { recursive: true, force: true });
    } catch {
      /* no scans were saved */
    }
  }

  /**
   * Hosted mode: deletes what has been on the server long enough. An upload or
   * a clone is deleted after `rootRetentionMs`, a session after `sessionTtlMs`,
   * and a directory that vanished by itself is dropped from the registry.
   */
  function sweepExpired(): void {
    const now = Date.now();
    const rootCutoff = now - rootRetentionMs;
    for (const [rootDir, entry] of [...roots.entries()]) {
      let gone = false;
      try {
        gone = !fs.existsSync(rootDir);
      } catch {
        gone = true;
      }
      if (!gone && entry.createdAt >= rootCutoff) continue;
      roots.delete(rootDir);
      try {
        fs.rmSync(rootDir, { recursive: true, force: true });
      } catch {
        /* already gone */
      }
    }

    const sessionCutoff = now - sessionTtlMs;
    for (const session of [...sessions.values()]) {
      if (session.createdAt < sessionCutoff) dropSession(session.id);
    }
  }

  /** Hosted mode: one scan at a time, and a per-session hourly budget. */
  function takeScanSlot(session: HostedSession | null, response: http.ServerResponse): boolean {
    if (!hosted) return true;
    if (runningScans >= maxConcurrentScans) {
      sendJson(response, 429, { error: 'the server is busy scanning another repository — try again in a moment' });
      return false;
    }
    if (session) {
      const cutoff = Date.now() - 60 * 60_000;
      session.scans = session.scans.filter((started) => started > cutoff);
      if (session.scans.length >= scansPerHour) {
        sendJson(response, 429, {
          error: `this session has used its ${scansPerHour} scans for the hour — try again later`,
        });
        return false;
      }
      session.scans.push(Date.now());
    }
    runningScans += 1;
    return true;
  }

  function releaseScanSlot(): void {
    if (hosted) runningScans = Math.max(0, runningScans - 1);
  }

  /**
   * Folder upload: `POST /api/upload` opens a session, `PUT /api/upload/<id>?path=<relative>`
   * stores one file with its path relative to the chosen folder, `POST /api/upload/<id>/commit`
   * closes the session and returns the directory to scan, `DELETE /api/upload/<id>` discards it.
   */
  async function handleUpload(
    request: http.IncomingMessage,
    response: http.ServerResponse,
    url: URL,
    route: string,
  ): Promise<void> {
    const method = request.method ?? 'GET';
    try {
      if (route === '/api/upload') {
        if (method !== 'POST') {
          sendJson(response, 405, { error: 'method not allowed' });
          return;
        }
        const session = uploads.start();
        sendJson(response, 200, { id: session.id, root: session.root });
        return;
      }

      const rest = route.slice('/api/upload/'.length);
      const commit = rest.endsWith('/commit');
      const id = commit ? rest.slice(0, -'/commit'.length) : rest;
      if (id.length === 0 || id.includes('/')) {
        sendJson(response, 404, { error: 'not found' });
        return;
      }

      if (commit) {
        if (method !== 'POST') {
          sendJson(response, 405, { error: 'method not allowed' });
          return;
        }
        const summary = uploads.commit(id);
        registerRoot(summary.rootDir, sessionOf(request), 'upload', path.basename(summary.rootDir));
        sendJson(response, 200, summary);
        return;
      }

      if (method === 'DELETE') {
        const removed = uploads.remove(id);
        sendJson(response, removed ? 200 : 404, removed ? { removed: true } : { error: 'unknown upload session' });
        return;
      }

      if (method !== 'PUT') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }

      const relative = url.searchParams.get('path') ?? '';
      const body = await readBuffer(request, MAX_UPLOAD_FILE_BYTES);
      const result = uploads.write(id, relative, body);
      sendJson(response, 200, { stored: true, files: result.files, bytes: result.bytes });
    } catch (error) {
      const status = error instanceof UploadError ? error.status : 500;
      sendJson(response, status, { error: (error as Error).message });
    }
  }

  const server = http.createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    const route = url.pathname;

    if (request.method === 'GET' && route === '/api/health') {
      sendJson(response, 200, { ok: true, service: 'proofgate-console', hosted });
      return;
    }

    if (request.method === 'GET' && route === '/api/meta') {
      sendJson(response, 200, {
        hosted,
        authRequired: hosted,
        authenticated: hosted ? sessionOf(request) !== null : true,
        /** Hosted mode: how long an upload or a clone stays on the server. */
        retentionHours: hosted ? Math.round((rootRetentionMs / 3_600_000) * 10) / 10 : null,
        defaultRoot,
        fixtures,
        rules: ALL_RULES.map((rule) => ({
          id: rule.id,
          cwe: rule.cwe,
          title: rule.title,
          description: rule.description,
        })),
      });
      return;
    }

    /* Hosted mode: the token is exchanged for a session cookie. */
    if (hosted && route === '/api/session') {
      const current = sessionOf(request);
      if (request.method === 'GET') {
        sendJson(response, 200, { authenticated: current !== null });
        return;
      }
      if (request.method === 'DELETE') {
        if (current) dropSession(current.id);
        response.setHeader('set-cookie', sessionCookie('', request, 0));
        sendJson(response, 200, { ok: true });
        return;
      }
      if (request.method !== 'POST') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }

      void (async (): Promise<void> => {
        try {
          const raw = await readBody(request);
          let given = '';
          try {
            const parsed = raw.length > 0 ? (JSON.parse(raw) as { token?: unknown }) : {};
            given = typeof parsed.token === 'string' ? parsed.token : '';
          } catch {
            sendJson(response, 400, { error: 'body must be JSON' });
            return;
          }
          if (!secretMatches(token, given)) {
            sendJson(response, 401, { error: 'that access token is not correct' });
            return;
          }

          const id = randomUUID();
          if (sessions.size >= MAX_SESSIONS) {
            const oldest = [...sessions.values()].sort((left, right) => left.createdAt - right.createdAt)[0];
            if (oldest) dropSession(oldest.id);
          }
          sessions.set(id, { id, createdAt: Date.now(), scans: [] });
          response.setHeader(
            'set-cookie',
            sessionCookie(id, request, Math.max(1, Math.round(sessionTtlMs / 1000))),
          );
          sendJson(response, 200, { ok: true });
        } catch (error) {
          sendJson(response, 500, { error: (error as Error).message });
        }
      })();
      return;
    }

    /* Everything else needs a session in hosted mode. */
    if (hosted && route.startsWith('/api/') && !PUBLIC_ROUTES.has(route)) {
      if (!requireSession(request, response)) return;
    }

    /* Hosted mode: the directories this session brought to the server. */
    if (route === '/api/roots') {
      if (!hosted) {
        sendJson(response, 404, { error: 'not found' });
        return;
      }
      if (request.method !== 'GET') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }
      const session = sessionOf(request);
      const mine = [...roots.entries()]
        .filter(([, entry]) => entry.sid === session?.id)
        .map(([rootDir, entry]) => ({ rootDir, kind: entry.kind, label: entry.label, createdAt: entry.createdAt }))
        .filter((entry) => fs.existsSync(entry.rootDir));
      sendJson(response, 200, { roots: mine });
      return;
    }

    if (hosted && (route === '/api/browse' || route === '/api/locate' || route === '/api/decide')) {
      const why =
        route === '/api/browse'
          ? 'the folder browser is off on the hosted console — upload a folder instead'
          : route === '/api/locate'
            ? 'looking for a folder on this machine is off on the hosted console — upload the folder instead'
            : 'decisions are off on the hosted console — they are written into the repository, and the server never writes into your code';
      sendJson(response, 404, { error: why });
      return;
    }

    if (request.method === 'GET' && route === '/api/browse') {
      const requested = url.searchParams.get('path');
      const target = requested && requested.length > 0 ? requested : defaultRoot;
      if (!target) {
        sendJson(response, 400, { error: 'no folder to list' });
        return;
      }
      const absolute = path.resolve(target);

      if (!fs.existsSync(absolute)) {
        sendJson(response, 404, { error: `not found: ${absolute}` });
        return;
      }
      if (!fs.statSync(absolute).isDirectory()) {
        sendJson(response, 400, { error: `not a directory: ${absolute}` });
        return;
      }

      try {
        sendJson(response, 200, listDirectories(absolute));
      } catch {
        // Permission denied and friends: say so instead of pretending it is empty.
        sendJson(response, 403, { error: `cannot read directory: ${absolute}` });
      }
      return;
    }

    if (route === '/api/tree' || route === '/api/file') {
      if (request.method !== 'GET') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }
      if (!originAllowed(request)) {
        sendJson(response, 403, { error: 'cross-origin file requests are refused' });
        return;
      }

      try {
        if (route === '/api/tree') {
          const requested = url.searchParams.get('root');
          const root = requested && requested.length > 0 ? requested : defaultRoot;
          if (!root) {
            sendJson(response, 400, { error: 'this scan has no directory to list' });
            return;
          }
          if (hosted && !ownsRoot(root, sessionOf(request))) {
            sendJson(response, 403, { error: 'that directory is not one of yours — upload a folder or clone a public repository' });
            return;
          }
          sendJson(response, 200, listFiles(root));
        } else {
          const requested = url.searchParams.get('path') ?? '';
          const root = url.searchParams.get('root');
          if (hosted) {
            // Without a root the route would read any path on the server, so the root is required here.
            if (!root || root.length === 0) {
              sendJson(response, 400, { error: 'this file view needs the directory it belongs to' });
              return;
            }
            if (!ownsRoot(root, sessionOf(request))) {
              sendJson(response, 403, { error: 'that directory is not one of yours — upload a folder or clone a public repository' });
              return;
            }
            sendJson(response, 200, readFileForView(requested, root));
            return;
          }
          sendJson(response, 200, readFileForView(requested, root && root.length > 0 ? root : undefined));
        }
      } catch (error) {
        const status = error instanceof FilesError ? error.status : 500;
        sendJson(response, status, { error: (error as Error).message });
      }
      return;
    }

    if (route === '/api/upload' || route.startsWith('/api/upload/')) {
      void handleUpload(request, response, url, route);
      return;
    }

    if (route === '/api/clone') {
      if (request.method !== 'POST') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }
      if (!originAllowed(request)) {
        sendJson(response, 403, { error: 'cross-origin clone requests are refused' });
        return;
      }

      void (async (): Promise<void> => {
        try {
          const raw = await readBuffer(request, MAX_BODY_BYTES);
          let parsed: unknown;
          try {
            parsed = raw.length > 0 ? JSON.parse(raw.toString('utf8')) : {};
          } catch {
            sendJson(response, 400, { error: 'body must be JSON' });
            return;
          }
          if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
            sendJson(response, 400, { error: 'body must be a JSON object' });
            return;
          }
          const link = (parsed as { url?: unknown }).url;
          if (typeof link !== 'string') {
            sendJson(response, 400, { error: 'url must be a string' });
            return;
          }

          const result = await cloneRepository(link, {
            baseDir: options.cloneBaseDir,
            runGit: options.cloneGit,
          });
          registerRoot(result.rootDir, sessionOf(request), 'clone', `${result.owner}/${result.name}`);
          sendJson(response, 200, result);
        } catch (error) {
          const status = error instanceof CloneError ? error.status : 500;
          sendJson(response, status, { error: (error as Error).message });
        }
      })();
      return;
    }

    if (route === '/api/decide') {
      if (request.method !== 'POST') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }

      // This is the one route that writes into the repository, so only the console's own page may ask.
      if (!originAllowed(request)) {
        sendJson(response, 403, { error: 'cross-origin decision requests are refused' });
        return;
      }

      void (async (): Promise<void> => {
        try {
          const raw = await readBody(request);
          let parsed: unknown;
          try {
            parsed = raw.length > 0 ? JSON.parse(raw) : {};
          } catch {
            sendJson(response, 400, { error: 'body must be JSON' });
            return;
          }
          if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
            sendJson(response, 400, { error: 'body must be a JSON object' });
            return;
          }

          const body = parsed as {
            rootDir?: unknown;
            findingId?: unknown;
            rationale?: unknown;
            decisionType?: unknown;
            expires?: unknown;
            by?: unknown;
          };
          const text = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined);

          const rootDir = text(body.rootDir);
          if (!rootDir) {
            sendJson(response, 400, { error: 'rootDir is required' });
            return;
          }

          sendJson(
            response,
            200,
            recordDecision({
              rootDir,
              findingId: text(body.findingId) ?? '',
              rationale: text(body.rationale) ?? '',
              decisionType: text(body.decisionType),
              expires: text(body.expires),
              by: text(body.by),
            }),
          );
        } catch (error) {
          const status = error instanceof DecideError ? error.status : 500;
          sendJson(response, status, { error: (error as Error).message });
        }
      })();
      return;
    }

    if (route === '/api/locate') {
      if (request.method !== 'POST') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }

      // The answer is a path on this machine, so only the console's own page may ask.
      if (!originAllowed(request)) {
        sendJson(response, 403, { error: 'cross-origin locate requests are refused' });
        return;
      }

      void (async (): Promise<void> => {
        try {
          const raw = await readBuffer(request, MAX_LOCATE_BODY_BYTES);
          let parsed: unknown;
          try {
            parsed = raw.length > 0 ? JSON.parse(raw.toString('utf8')) : {};
          } catch {
            sendJson(response, 400, { error: 'body must be JSON' });
            return;
          }
          if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
            sendJson(response, 400, { error: 'body must be a JSON object' });
            return;
          }
          const result = await locate(parsed as LocateRequest, {
            extraRoots: options.locateRoots ?? (defaultRoot ? [defaultRoot] : []),
            restrictToRoots: Array.isArray(options.locateRoots),
          });
          const status =
            result.status === 'found'
              ? 200
              : result.status === 'not-found'
                ? 404
                : result.status === 'ambiguous'
                  ? 409
                  : 503;
          sendJson(response, status, result);
        } catch (error) {
          const status = error instanceof LocateError ? error.status : 500;
          sendJson(response, status, { error: (error as Error).message });
        }
      })();
      return;
    }

    if (request.method === 'POST' && (route === '/api/scan' || route === '/api/report')) {
      void (async (): Promise<void> => {
        const session = sessionOf(request);
        let slot = false;
        try {
          const raw = await readBody(request);
          const body = (raw ? JSON.parse(raw) : {}) as Partial<ScanRequest> & {
            format?: string;
            saveHistory?: boolean;
            historyId?: unknown;
          };
          // Only a scan is saved; a report re-runs the engine and must not add a second copy.
          const saveHistory = route === '/api/scan' && body.saveHistory !== false;
          const store = historyOf(session);

          // A report for a saved scan renders that saved result, so the export says what the
          // scan on screen says even if the repository has changed since.
          const historyId = typeof body.historyId === 'string' && body.historyId.length > 0 ? body.historyId : null;
          if (route === '/api/report' && historyId) {
            if (!originAllowed(request)) {
              sendJson(response, 403, { error: 'cross-origin report requests are refused' });
              return;
            }
            const saved = store.get(historyId);
            const savedFormat = body.format === 'markdown' ? 'markdown' : 'sarif';
            const savedText = savedFormat === 'markdown' ? toMarkdown(saved.result) : toSarifJson(saved.result);
            response.writeHead(200, {
              'content-type':
                savedFormat === 'markdown'
                  ? 'text/markdown; charset=utf-8'
                  : 'application/sarif+json; charset=utf-8',
              'content-length': Buffer.byteLength(savedText),
              'cache-control': 'no-store',
            });
            response.end(savedText);
            return;
          }
          const requestedRoot = typeof body.rootDir === 'string' && body.rootDir.length > 0 ? body.rootDir : null;
          if (hosted && !requestedRoot) {
            sendJson(response, 400, {
              error: 'choose a repository first: upload a folder or clone a public repository',
            });
            return;
          }
          const rootDir = requestedRoot ?? defaultRoot;
          if (!rootDir) {
            sendJson(response, 400, { error: 'no directory to scan' });
            return;
          }
          const absolute = path.resolve(rootDir);

          if (hosted && !ownsRoot(absolute, session)) {
            sendJson(response, 403, {
              error: 'that directory is not one of yours — upload a folder or clone a public repository',
            });
            return;
          }

          if (!fs.existsSync(absolute) || !fs.statSync(absolute).isDirectory()) {
            sendJson(response, 400, { error: `not a directory: ${absolute}` });
            return;
          }

          if (!takeScanSlot(session, response)) return;
          slot = true;

          const mode: ScanMode = body.mode === 'staged' || body.mode === 'range' ? body.mode : 'full';

          // Every option is checked here: a bad value would otherwise reach git (a ref) or
          // silently change what the scan covers (an empty or unknown rule list).
          let onlyRules: string[] | undefined;
          if (body.onlyRules !== undefined) {
            if (!Array.isArray(body.onlyRules) || body.onlyRules.length === 0) {
              sendJson(response, 400, { error: 'onlyRules must list at least one rule id' });
              return;
            }
            const known = new Set(ALL_RULES.map((rule) => rule.id));
            const unknown = body.onlyRules.filter((id) => typeof id !== 'string' || !known.has(id));
            if (unknown.length > 0) {
              sendJson(response, 400, { error: `unknown rule id: ${String(unknown[0])}` });
              return;
            }
            onlyRules = [...new Set(body.onlyRules as string[])];
          }

          const result = analyze({
            rootDir: absolute,
            mode,
            baseRef: checkedRef(body.baseRef, 'baseRef'),
            headRef: checkedRef(body.headRef, 'headRef'),
            onlyRules,
            maxFiles: boundedInteger(body.maxFiles, 'maxFiles', 5_000),
            maxDepth: boundedInteger(body.maxDepth, 'maxDepth', 64),
          });

          if (route === '/api/report') {
            const format = body.format === 'markdown' ? 'markdown' : 'sarif';
            const text = format === 'markdown' ? toMarkdown(result) : toSarifJson(result);
            response.writeHead(200, {
              'content-type':
                format === 'markdown'
                  ? 'text/markdown; charset=utf-8'
                  : 'application/sarif+json; charset=utf-8',
              'content-length': Buffer.byteLength(text),
              'cache-control': 'no-store',
            });
            response.end(text);
            return;
          }

          sendJson(response, 200, { result, historyId: saveHistory ? store.save(result).id : null });
        } catch (error) {
          const status = error instanceof OptionError ? 400 : error instanceof HistoryError ? error.status : 500;
          sendJson(response, status, { error: (error as Error).message });
        } finally {
          if (slot) releaseScanSlot();
        }
      })();
      return;
    }

    if (route === '/api/history' || route.startsWith('/api/history/') || route === '/api/diff') {
      if (!originAllowed(request)) {
        sendJson(response, 403, { error: 'cross-origin history requests are refused' });
        return;
      }

      try {
        const store = historyOf(sessionOf(request));
        if (route === '/api/history') {
          if (request.method === 'GET') {
            const root = url.searchParams.get('root');
            sendJson(response, 200, { entries: store.list(root && root.length > 0 ? root : undefined) });
            return;
          }
          if (request.method === 'DELETE') {
            const root = url.searchParams.get('root');
            sendJson(response, 200, { removed: store.clear(root && root.length > 0 ? root : undefined) });
            return;
          }
          sendJson(response, 405, { error: 'method not allowed' });
          return;
        }

        if (route === '/api/diff') {
          if (request.method !== 'GET') {
            sendJson(response, 405, { error: 'method not allowed' });
            return;
          }
          const from = url.searchParams.get('from') ?? '';
          const to = url.searchParams.get('to') ?? '';
          if (!from || !to) {
            sendJson(response, 400, { error: 'both from and to are required' });
            return;
          }
          sendJson(response, 200, diffScans(store.get(from).result, store.get(to).result));
          return;
        }

        const id = route.slice('/api/history/'.length);
        if (request.method === 'GET') {
          const { result, ...entry } = store.get(id);
          sendJson(response, 200, { entry, result });
          return;
        }
        if (request.method === 'DELETE') {
          const removed = store.remove(id);
          sendJson(response, removed ? 200 : 404, removed ? { removed: true } : { error: 'no such scan' });
          return;
        }
        sendJson(response, 405, { error: 'method not allowed' });
      } catch (error) {
        const status = error instanceof HistoryError ? error.status : 500;
        sendJson(response, status, { error: (error as Error).message });
      }
      return;
    }

    if (request.method === 'GET' || request.method === 'HEAD') {
      const file = resolveInside(publicDir, route);
      if (!file || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
        sendJson(response, 404, { error: 'not found' });
        return;
      }
      const type = MIME_TYPES[path.extname(file).toLowerCase()] ?? 'application/octet-stream';
      const body = fs.readFileSync(file);
      response.writeHead(200, {
        'content-type': type,
        'content-length': body.length,
        'cache-control': 'no-store',
      });
      response.end(request.method === 'HEAD' ? undefined : body);
      return;
    }

    sendJson(response, 405, { error: 'method not allowed' });
  });

  if (hosted && sweepIntervalMs > 0) {
    sweepExpired();
    const timer = setInterval(sweepExpired, sweepIntervalMs);
    timer.unref();
    server.once('close', () => {
      clearInterval(timer);
    });
  }

  return server;
}

export interface StartedConsole {
  server: http.Server;
  port: number;
  url: string;
  close(): Promise<void>;
}

export async function startConsole(
  options: ConsoleOptions & { host?: string; port?: number } = {},
): Promise<StartedConsole> {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 0;
  const server = createConsoleServer(options);

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });

  const address = server.address();
  const actualPort = typeof address === 'object' && address !== null ? address.port : port;

  return {
    server,
    port: actualPort,
    url: `http://${host}:${actualPort}`,
    close(): Promise<void> {
      return new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      });
    },
  };
}
