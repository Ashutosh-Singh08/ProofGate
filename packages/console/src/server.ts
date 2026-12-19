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
