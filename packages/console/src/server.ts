import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { ALL_RULES, analyze, toMarkdown, toSarifJson } from '@proofgate/core';
import type { ScanMode } from '@proofgate/types';

export interface ConsoleOptions {
  /** Directory shown by default in the UI. */
  defaultRoot?: string;
  /** Quick-pick directories offered in the UI. */
  fixtures?: string[];
  /** Directory containing the static assets (defaults to `<package>/public`). */
  publicDir?: string;
}

const MAX_BODY_BYTES = 64 * 1024;

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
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

/**
 * Tiny HTTP server for the local console.
 *
 * Binds to 127.0.0.1 only. It exposes the *real* engine — the UI is a view,
 * it never computes findings itself.
 */
export function createConsoleServer(options: ConsoleOptions = {}): http.Server {
  const defaultRoot = options.defaultRoot ?? process.cwd();
  const fixtures = options.fixtures ?? [];
  const publicDir = options.publicDir ?? path.resolve(__dirname, '..', 'public');

  return http.createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    const route = url.pathname;

    if (request.method === 'GET' && route === '/api/health') {
      sendJson(response, 200, { ok: true, service: 'proofgate-console' });
      return;
    }

    if (request.method === 'GET' && route === '/api/meta') {
      sendJson(response, 200, {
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

    if (request.method === 'GET' && route === '/api/browse') {
      const requested = url.searchParams.get('path');
      const target = requested && requested.length > 0 ? requested : defaultRoot;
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

    if (request.method === 'POST' && (route === '/api/scan' || route === '/api/report')) {
      void (async (): Promise<void> => {
        try {
          const raw = await readBody(request);
          const body = (raw ? JSON.parse(raw) : {}) as Partial<ScanRequest> & { format?: string };
          const rootDir = typeof body.rootDir === 'string' && body.rootDir.length > 0 ? body.rootDir : defaultRoot;
          const absolute = path.resolve(rootDir);

          if (!fs.existsSync(absolute) || !fs.statSync(absolute).isDirectory()) {
            sendJson(response, 400, { error: `not a directory: ${absolute}` });
            return;
          }

          const mode: ScanMode = body.mode === 'staged' || body.mode === 'range' ? body.mode : 'full';
          const result = analyze({
            rootDir: absolute,
            mode,
            baseRef: body.baseRef,
            headRef: body.headRef,
            onlyRules: Array.isArray(body.onlyRules) && body.onlyRules.length > 0 ? body.onlyRules : undefined,
            maxFiles: typeof body.maxFiles === 'number' ? body.maxFiles : undefined,
            maxDepth: typeof body.maxDepth === 'number' ? body.maxDepth : undefined,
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

          sendJson(response, 200, { result });
        } catch (error) {
          sendJson(response, 500, { error: (error as Error).message });
        }
      })();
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
