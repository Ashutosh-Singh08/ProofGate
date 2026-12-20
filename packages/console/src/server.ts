import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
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
  /** Native dialog implementation; defaults to the operating system's own picker. */
  pick?: Picker;
  /** Upload workspace; defaults to a temporary directory under the OS temp dir. */
  uploads?: UploadStore;
}

export type PickKind = 'folder' | 'file';

export interface PickRequest {
  kind: PickKind;
  /** Folder (or file) the dialog should start in. */
  start?: string;
}

export interface PickResult {
  /** Absolute path that was chosen, or `null` when the dialog was cancelled. */
  path: string | null;
  /** Directory to scan: the folder itself, or the folder containing a chosen file. */
  folder: string | null;
  cancelled: boolean;
}

export type Picker = (request: PickRequest, signal: AbortSignal) => Promise<PickResult>;

/** A dialog nobody answers must not leak a process forever. */
const PICK_TIMEOUT_MS = 10 * 60_000;
const PICK_MARKER = 'PROOFGATE_PICKED:';
const CANCEL_MARKER = 'PROOFGATE_CANCELLED';

/** Raised when this platform has no picker we know how to drive. */
export class PickerUnsupportedError extends Error {}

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

/**
 * Windows PowerShell dialog.
 *
 * The kind and the start path are base64-encoded rather than interpolated, so
 * no path can break out of the script. The dialog is owned by an invisible
 * top-most form, so it appears above the browser instead of behind it.
 */
export function buildWindowsPickScript(kind: PickKind, start: string): string {
  const encode = (value: string): string => Buffer.from(value, 'utf8').toString('base64');
  return [
    "$ErrorActionPreference = 'Stop'",
    'Add-Type -AssemblyName System.Windows.Forms',
    'Add-Type -AssemblyName System.Drawing',
    `$kind = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${encode(kind)}'))`,
    `$start = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${encode(start)}'))`,
    '',
    '$owner = New-Object System.Windows.Forms.Form',
    '$owner.TopMost = $true',
    '$owner.ShowInTaskbar = $false',
    '$owner.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None',
    '$owner.Size = New-Object System.Drawing.Size(1, 1)',
    '$owner.Opacity = 0',
    '$owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual',
    '$owner.Location = New-Object System.Drawing.Point(-2000, -2000)',
    '',
    "if ($kind -eq 'folder') {",
    '  $dialog = New-Object System.Windows.Forms.FolderBrowserDialog',
    '  $dialog.ShowNewFolderButton = $true',
    "  if ($start -ne '' -and (Test-Path -LiteralPath $start -PathType Container)) { $dialog.SelectedPath = $start }",
    '} else {',
    '  $dialog = New-Object System.Windows.Forms.OpenFileDialog',
    '  $dialog.CheckFileExists = $true',
    '  $dialog.Multiselect = $false',
    "  if ($start -ne '' -and (Test-Path -LiteralPath $start)) {",
    '    if (Test-Path -LiteralPath $start -PathType Container) {',
    '      $dialog.InitialDirectory = $start',
    '    } else {',
    '      $dialog.InitialDirectory = [System.IO.Path]::GetDirectoryName($start)',
    '      $dialog.FileName = [System.IO.Path]::GetFileName($start)',
    '    }',
    '  }',
    '}',
    '',
    '$owner.Show()',
    '$result = $dialog.ShowDialog($owner)',
    "if ($kind -eq 'folder') { $picked = $dialog.SelectedPath } else { $picked = $dialog.FileName }",
    "if ($result -eq [System.Windows.Forms.DialogResult]::OK -and $picked) {",
    `  [Console]::Out.Write('${PICK_MARKER}' + $picked)`,
    '} else {',
    `  [Console]::Out.Write('${CANCEL_MARKER}')`,
    '}',
    '$owner.Dispose()',
    '',
  ].join('\n');
}

interface ProcessResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

function runProcess(command: string, args: string[], signal: AbortSignal): Promise<ProcessResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { windowsHide: true });
    let stdout = '';
    let stderr = '';
    let settled = false;

    const settleResolve = (result: ProcessResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      resolve(result);
    };
    const settleReject = (error: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      reject(error);
    };

    const timer = setTimeout(() => {
      child.kill();
      settleReject(new Error('the picker was left open for too long and was closed'));
    }, PICK_TIMEOUT_MS);

    const onAbort = (): void => {
      child.kill();
    };
    signal.addEventListener('abort', onAbort);

    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (error: Error) => settleReject(error));
    child.on('close', (code) => settleResolve({ code, stdout, stderr }));
  });
}

async function windowsPicker(request: PickRequest, signal: AbortSignal): Promise<PickResult> {
  const script = buildWindowsPickScript(request.kind, request.start ?? '');
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const shell = process.env.PROOFGATE_POWERSHELL ?? 'powershell.exe';

  const { code, stdout, stderr } = await runProcess(
    shell,
    ['-NoProfile', '-NonInteractive', '-STA', '-EncodedCommand', encoded],
    signal,
  );

  const out = stdout.trim();
  if (out.startsWith(PICK_MARKER)) {
    const picked = out.slice(PICK_MARKER.length).trim();
    return { path: picked, folder: request.kind === 'file' ? path.dirname(picked) : picked, cancelled: false };
  }
  if (out.startsWith(CANCEL_MARKER) || (code === 0 && out.length === 0)) {
    return { path: null, folder: null, cancelled: true };
  }
  throw new Error(stderr.trim() || out || `picker exited with code ${code}`);
}

async function posixPicker(request: PickRequest, signal: AbortSignal): Promise<PickResult> {
  const darwin = process.platform === 'darwin';
  const command = darwin ? 'osascript' : 'zenity';
  const args = darwin
    ? ['-e', request.kind === 'folder' ? 'POSIX path of (choose folder)' : 'POSIX path of (choose file)']
    : request.kind === 'folder'
      ? ['--file-selection', '--directory']
      : ['--file-selection'];

  let result: ProcessResult;
  try {
    result = await runProcess(command, args, signal);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new PickerUnsupportedError(
        `${command} is not available, so no native dialog can be opened on this machine`,
      );
    }
    throw error;
  }

  const out = result.stdout.trim();
  if (result.code === 0 && out.length > 0) {
    const picked = path.resolve(out);
    return { path: picked, folder: request.kind === 'file' ? path.dirname(picked) : picked, cancelled: false };
  }
  if (result.code === 1) {
    // Both osascript and zenity exit 1 when the user cancels.
    return { path: null, folder: null, cancelled: true };
  }
  throw new Error(result.stderr.trim() || `${command} exited with code ${result.code}`);
}

/** The operating system's own file/folder dialog, driven from the local server. */
export function createPlatformPicker(): Picker {
  return (request, signal) => {
    if (process.platform === 'win32') return windowsPicker(request, signal);
    if (process.platform === 'darwin' || process.platform === 'linux') return posixPicker(request, signal);
    return Promise.reject(new PickerUnsupportedError(`no picker is implemented for ${process.platform}`));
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
  const pick = options.pick ?? createPlatformPicker();
  const uploads = options.uploads ?? createUploadStore();
  let pickerBusy = false;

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
        sendJson(response, 200, uploads.commit(id));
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

    if (route === '/api/upload' || route.startsWith('/api/upload/')) {
      void handleUpload(request, response, url, route);
      return;
    }

    if (route === '/api/pick') {
      if (request.method !== 'POST') {
        sendJson(response, 405, { error: 'method not allowed' });
        return;
      }

      // Only the console's own page may pop a dialog on the user's desktop.
      const origin = request.headers.origin;
      const host = request.headers.host;
      if (origin && host) {
        let originHost: string;
        try {
          originHost = new URL(origin).host;
        } catch {
          sendJson(response, 403, { error: 'cross-origin picker requests are refused' });
          return;
        }
        if (originHost !== host) {
          sendJson(response, 403, { error: 'cross-origin picker requests are refused' });
          return;
        }
      }

      if (pickerBusy) {
        sendJson(response, 409, { error: 'a picker is already open' });
        return;
      }
      pickerBusy = true;

      void (async (): Promise<void> => {
        const controller = new AbortController();
        response.on('close', () => {
          if (!response.writableEnded) controller.abort();
        });

        try {
          const raw = await readBody(request);
          const body = (raw ? JSON.parse(raw) : {}) as { kind?: string; start?: string };
          const kind: PickKind = body.kind === 'file' ? 'file' : 'folder';
          const start = typeof body.start === 'string' && body.start.length > 0 ? body.start : undefined;
          const result = await pick({ kind, start }, controller.signal);
          sendJson(response, 200, result);
        } catch (error) {
          if (controller.signal.aborted || response.writableEnded) return;
          const message = (error as Error).message;
          const status = error instanceof PickerUnsupportedError ? 501 : 500;
          sendJson(response, status, { error: message });
        } finally {
          pickerBusy = false;
        }
      })();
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
