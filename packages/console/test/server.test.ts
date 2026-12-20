import http from 'node:http';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import {
  buildWindowsPickScript,
  PickerUnsupportedError,
  startConsole,
  type PickRequest,
  type PickResult,
  type StartedConsole,
} from '../src/server';
import {
  createUploadStore,
  MAX_UPLOAD_DEPTH,
  MAX_UPLOAD_FILE_BYTES,
  resolveUploadPath,
} from '../src/upload';

const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');

let started: StartedConsole;

beforeAll(async () => {
  started = await startConsole({
    port: 0,
    defaultRoot: fixture,
    fixtures: [fixture],
  });
});

afterAll(async () => {
  await started.close();
});

/** Raw request so the client cannot normalise traversal paths away. */
function rawGet(requestPath: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const request = http.request(
      { host: '127.0.0.1', port: started.port, path: requestPath, method: 'GET' },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('end', () =>
          resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }),
        );
      },
    );
    request.on('error', reject);
    request.end();
  });
}

async function postJson(route: string, payload: unknown): Promise<{ status: number; body: any }> {
  const response = await fetch(`${started.url}${route}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return { status: response.status, body: await response.json() };
}

describe('console server', () => {
  it('answers the health check', async () => {
    const response = await fetch(`${started.url}/api/health`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, service: 'proofgate-console' });
  });

  it('exposes the rule catalogue and fixture quick-picks', async () => {
    const response = await fetch(`${started.url}/api/meta`);
    const body = (await response.json()) as {
      defaultRoot: string;
      fixtures: string[];
      rules: Array<{ id: string }>;
    };
    expect(response.status).toBe(200);
    expect(body.defaultRoot).toBe(fixture);
    expect(body.fixtures).toContain(fixture);
    expect(body.rules.map((rule) => rule.id)).toEqual(
      expect.arrayContaining([
        'sqli',
        'nosqli',
        'auth',
        'cmd-exec',
        'ssrf',
        'path-traversal',
        'redirect',
        'idor',
        'secrets',
        'config',
      ]),
    );
  });

  it('serves the single page app shell', async () => {
    const response = await fetch(`${started.url}/`);
    const html = await response.text();
    expect(response.status).toBe(200);
    expect(html).toContain('ProofGate');
    expect(html).toContain('/app.js');
  });

  it('serves the static assets', async () => {
    const script = await fetch(`${started.url}/app.js`);
    expect(script.status).toBe(200);
    expect(script.headers.get('content-type')).toContain('javascript');

    const styles = await fetch(`${started.url}/styles.css`);
    expect(styles.status).toBe(200);
    expect(styles.headers.get('content-type')).toContain('css');
  });

  it('refuses to serve files outside the public directory', async () => {
    const response = await rawGet(`/${encodeURIComponent('../package.json')}`);
    expect(response.status).toBe(404);
  });

  it('returns 404 for an unknown asset', async () => {
    const response = await fetch(`${started.url}/nope.js`);
    expect(response.status).toBe(404);
  });

  it('scans a repository and returns findings with attack paths', async () => {
    const { status, body } = await postJson('/api/scan', { rootDir: fixture, mode: 'full' });
    expect(status).toBe(200);

    const result = body.result;
    expect(result.gateStatus).toBe('BLOCK');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.routesScanned).toBeGreaterThan(0);
    expect(result.contextTrace.length).toBe(result.filesRead);

    // Secrets/config findings are file-level and have no attack path, so the
    // path assertion uses a finding that is reachable from a route.
    const finding = result.findings.find((candidate: { routeId?: string }) => Boolean(candidate.routeId));
    expect(finding).toBeDefined();
    expect(finding.attackPath.length).toBeGreaterThan(1);
    expect(finding.remediation.length).toBeGreaterThan(0);
    expect(finding.astHash).toMatch(/^[a-f0-9]{64}$/);

    for (const entry of result.findings) {
      expect(entry.remediation.length).toBeGreaterThan(0);
      expect(entry.astHash).toMatch(/^[a-f0-9]{64}$/);
    }
  });

  it('supports rule filtering', async () => {
    const { body } = await postJson('/api/scan', { rootDir: fixture, mode: 'full', onlyRules: ['sqli'] });
    expect(body.result.findings.length).toBeGreaterThan(0);
    expect(body.result.findings.every((finding: { ruleId: string }) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('renders a SARIF 2.1.0 report', async () => {
    const response = await fetch(`${started.url}/api/report`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ rootDir: fixture, mode: 'full', format: 'sarif' }),
    });
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('sarif+json');

    const sarif = (await response.json()) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]!.results.length).toBeGreaterThan(0);
  });

  it('renders an idempotent PR comment', async () => {
    const response = await fetch(`${started.url}/api/report`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ rootDir: fixture, mode: 'full', format: 'markdown' }),
    });
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/markdown');

    const markdown = await response.text();
    expect(markdown.startsWith('<!-- proofgate:pr-comment -->')).toBe(true);
    expect(markdown).toContain('ProofGate security gate');
  });

  it('rejects a report request for a path that is not a directory', async () => {
    const { status, body } = await postJson('/api/report', { rootDir: path.join(fixture, 'package.json') });
    expect(status).toBe(400);
    expect(body.error).toContain('not a directory');
  });

  it('rejects a path that is not a directory', async () => {
    const { status, body } = await postJson('/api/scan', { rootDir: path.join(fixture, 'package.json') });
    expect(status).toBe(400);
    expect(body.error).toContain('not a directory');
  });

  describe('GET /api/browse', () => {
    let tree: string;

    beforeAll(() => {
      tree = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-browse-'));
      fs.mkdirSync(path.join(tree, 'zeta'));
      fs.mkdirSync(path.join(tree, 'Alpha'));
      fs.mkdirSync(path.join(tree, 'nested', 'deeper'), { recursive: true });
      fs.writeFileSync(path.join(tree, 'a-file.txt'), 'not a directory');
    });

    afterAll(() => {
      fs.rmSync(tree, { recursive: true, force: true });
    });

    it('lists only sub-directories, sorted case-insensitively', async () => {
      const response = await fetch(`${started.url}/api/browse?path=${encodeURIComponent(tree)}`);
      const body = (await response.json()) as {
        path: string;
        parent: string | null;
        directories: Array<{ name: string; path: string }>;
        truncated: boolean;
      };

      expect(response.status).toBe(200);
      expect(body.path).toBe(path.resolve(tree));
      expect(body.directories.map((entry) => entry.name)).toEqual(['Alpha', 'nested', 'zeta']);
      expect(body.directories.every((entry) => entry.path.startsWith(path.resolve(tree)))).toBe(true);
      expect(body.truncated).toBe(false);
      expect(body.parent).toBe(path.dirname(path.resolve(tree)));
    });

    it('defaults to the configured root when no path is given', async () => {
      const response = await fetch(`${started.url}/api/browse`);
      const body = (await response.json()) as { path: string };

      expect(response.status).toBe(200);
      expect(body.path).toBe(path.resolve(fixture));
    });

    it('answers 400 for a file and 404 for a path that does not exist', async () => {
      const file = await fetch(`${started.url}/api/browse?path=${encodeURIComponent(path.join(tree, 'a-file.txt'))}`);
      expect(file.status).toBe(400);
      expect(((await file.json()) as { error: string }).error).toContain('not a directory');

      const missing = await fetch(`${started.url}/api/browse?path=${encodeURIComponent(path.join(tree, 'nope'))}`);
      expect(missing.status).toBe(404);
      expect(((await missing.json()) as { error: string }).error).toContain('not found');
    });

    it('refuses a method other than GET', async () => {
      const response = await fetch(`${started.url}/api/browse`, { method: 'POST' });
      expect(response.status).toBe(405);
    });

    it('serves the browser markup and client code', async () => {
      const html = await (await fetch(`${started.url}/`)).text();
      expect(html).toContain('id="browse-button"');
      expect(html).toContain('id="browse-modal"');

      const script = await (await fetch(`${started.url}/app.js`)).text();
      expect(script).toContain('/api/browse?path=');
    });
  });

  describe('POST /api/pick', () => {
    let pickerStarted: StartedConsole;
    let seen: PickRequest[] = [];
    let behaviour: (request: PickRequest, signal: AbortSignal) => Promise<PickResult>;

    beforeAll(async () => {
      seen = [];
      behaviour = async () => ({ path: '/chosen', folder: '/chosen', cancelled: false });
      pickerStarted = await startConsole({
        port: 0,
        defaultRoot: fixture,
        fixtures: [fixture],
        pick: async (request, signal) => {
          seen.push(request);
          return behaviour(request, signal);
        },
      });
    });

    afterAll(async () => {
      await pickerStarted.close();
    });

    async function pick(payload: unknown, init: RequestInit = {}): Promise<{ status: number; body: any }> {
      const response = await fetch(`${pickerStarted.url}/api/pick`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
        body: JSON.stringify(payload),
        ...init,
      });
      return { status: response.status, body: await response.json() };
    }

    it('forwards the kind and start path and returns the chosen folder', async () => {
      seen = [];
      behaviour = async () => ({ path: '/chosen', folder: '/chosen', cancelled: false });

      const { status, body } = await pick({ kind: 'folder', start: fixture });
      expect(status).toBe(200);
      expect(body).toEqual({ path: '/chosen', folder: '/chosen', cancelled: false });
      expect(seen).toEqual([{ kind: 'folder', start: fixture }]);
    });

    it('defaults to a folder pick when the kind is missing or unknown', async () => {
      seen = [];
      await pick({});
      await pick({ kind: 'device' });
      expect(seen.map((request) => request.kind)).toEqual(['folder', 'folder']);
      expect(seen[0]!.start).toBeUndefined();
    });

    it('reports a cancelled dialog without inventing a path', async () => {
      behaviour = async () => ({ path: null, folder: null, cancelled: true });
      const { status, body } = await pick({ kind: 'file' });
      expect(status).toBe(200);
      expect(body).toEqual({ path: null, folder: null, cancelled: true });
    });

    it('answers 500 when the dialog fails and 501 when no dialog exists', async () => {
      behaviour = async () => {
        throw new Error('picker exploded');
      };
      const failed = await pick({ kind: 'folder' });
      expect(failed.status).toBe(500);
      expect(failed.body.error).toBe('picker exploded');

      behaviour = async () => {
        throw new PickerUnsupportedError('no picker on this platform');
      };
      const unsupported = await pick({ kind: 'folder' });
      expect(unsupported.status).toBe(501);
      expect(unsupported.body.error).toContain('no picker');
    });

    it('refuses a second dialog while one is open', async () => {
      let release: (result: PickResult) => void = () => undefined;
      behaviour = () =>
        new Promise<PickResult>((resolve) => {
          release = resolve;
        });

      const first = pick({ kind: 'folder' });
      await new Promise((resolve) => setTimeout(resolve, 50));

      const second = await pick({ kind: 'folder' });
      expect(second.status).toBe(409);
      expect(second.body.error).toContain('already open');

      release({ path: '/one', folder: '/one', cancelled: false });
      expect((await first).status).toBe(200);

      // The slot is free again.
      behaviour = async () => ({ path: '/two', folder: '/two', cancelled: false });
      expect((await pick({ kind: 'folder' })).status).toBe(200);
    });

    it("refuses a foreign origin and allows the console's own", async () => {
      behaviour = async () => ({ path: '/chosen', folder: '/chosen', cancelled: false });

      const foreign = await pick({ kind: 'folder' }, { headers: { origin: 'http://evil.example' } });
      expect(foreign.status).toBe(403);

      const own = await pick({ kind: 'folder' }, { headers: { origin: pickerStarted.url } });
      expect(own.status).toBe(200);
    });

    it('refuses a method other than POST', async () => {
      const response = await fetch(`${pickerStarted.url}/api/pick`);
      expect(response.status).toBe(405);
    });
  });

  describe('folder upload', () => {
    let uploadStarted: StartedConsole;
    let base: string;

    beforeAll(async () => {
      base = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-upload-store-'));
      uploadStarted = await startConsole({
        port: 0,
        defaultRoot: fixture,
        fixtures: [fixture],
        uploads: createUploadStore(path.join(base, 'uploads')),
      });
    });

    afterAll(async () => {
      await uploadStarted.close();
      fs.rmSync(base, { recursive: true, force: true });
    });

    async function startSession(): Promise<{ id: string; root: string }> {
      const response = await fetch(`${uploadStarted.url}/api/upload`, { method: 'POST' });
      expect(response.status).toBe(200);
      return (await response.json()) as { id: string; root: string };
    }

    async function put(id: string, relative: string, body: string): Promise<Response> {
      return fetch(`${uploadStarted.url}/api/upload/${id}?path=${encodeURIComponent(relative)}`, {
        method: 'PUT',
        body,
      });
    }

    it('stores files under their relative paths and returns the directory to scan', async () => {
      const session = await startSession();
      expect(session.root.startsWith(path.join(base, 'uploads'))).toBe(true);

      expect((await put(session.id, 'repo/src/app.js', 'module.exports = 1;')).status).toBe(200);
      expect((await put(session.id, 'repo/src/util/../helper.js', 'export const a = 1;')).status).toBe(400);
      const backslash = String.fromCharCode(92);
      expect((await put(session.id, ['repo', 'src', 'win.js'].join(backslash), 'const w = 1;')).status).toBe(200);
      expect((await put(session.id, 'repo/README.md', '# readme')).status).toBe(200);

      const summary = (await (
        await fetch(`${uploadStarted.url}/api/upload/${session.id}/commit`, { method: 'POST' })
      ).json()) as { rootDir: string; files:number; bytes: number; skipped: unknown[] };

      expect(summary.rootDir).toBe(session.root);
      expect(summary.files).toBe(3);
      expect(summary.bytes).toBe('module.exports = 1;'.length + 'const w = 1;'.length + '# readme'.length);
      expect(fs.readFileSync(path.join(session.root, 'repo', 'src', 'app.js'), 'utf8')).toBe('module.exports = 1;');
      expect(fs.readFileSync(path.join(session.root, 'repo', 'src', 'win.js'), 'utf8')).toBe('const w = 1;');
      expect(fs.readFileSync(path.join(session.root, 'repo', 'README.md'), 'utf8')).toBe('# readme');
    });

    it('refuses every path that would leave the session directory', async () => {
      const session = await startSession();
      const backslash = String.fromCharCode(92);
      const nul = String.fromCharCode(0);
      const unsafe = [
        '/etc/passwd',
        'C:' + backslash + 'Windows' + backslash + 'evil.txt',
        '../escape.txt',
        'sub/../../escape.txt',
        '..' + backslash + 'escape.txt',
        'nul' + nul + 'byte.txt',
        '',
        Array.from({ length: MAX_UPLOAD_DEPTH + 1 }, (_, index) => `d${index}`).join('/') + '/deep.txt',
      ];

      for (const relative of unsafe) {
        const response = await put(session.id, relative, 'payload');
        expect(response.status, `expected 400 for ${JSON.stringify(relative)}`).toBe(400);
      }

      // Nothing escaped: neither the session root nor its parents grew a file.
      expect(fs.readdirSync(session.root)).toEqual([]);
      expect(fs.existsSync(path.join(base, 'escape.txt'))).toBe(false);
      expect(fs.existsSync(path.join(path.dirname(base), 'escape.txt'))).toBe(false);
    });

    it('answers 404 for an unknown session, 409 after commit and 400 for an empty commit', async () => {
      const unknown = await put('00000000-0000-4000-8000-000000000000', 'a.js', 'x');
      expect(unknown.status).toBe(404);

      const session = await startSession();
      const empty = await fetch(`${uploadStarted.url}/api/upload/${session.id}/commit`, { method: 'POST' });
      expect(empty.status).toBe(400);
      expect(((await empty.json()) as { error: string }).error).toContain('no files');

      await put(session.id, 'a.js', 'x');
      expect((await fetch(`${uploadStarted.url}/api/upload/${session.id}/commit`, { method: 'POST' })).status).toBe(
        200,
      );
      expect((await put(session.id, 'b.js', 'y')).status).toBe(409);
    });

    it('refuses a file larger than the per-file cap', async () => {
      const session = await startSession();
      const oversized = Buffer.alloc(MAX_UPLOAD_FILE_BYTES + 1, 0x61);
      const response = await fetch(`${uploadStarted.url}/api/upload/${session.id}?path=big.bin`, {
        method: 'PUT',
        body: oversized,
      });
      expect(response.status).toBe(413);
      expect(fs.readdirSync(session.root)).toEqual([]);
    });

    it('discards a session on DELETE and then forgets it', async () => {
      const session = await startSession();
      await put(session.id, 'a.js', 'x');

      const removed = await fetch(`${uploadStarted.url}/api/upload/${session.id}`, { method: 'DELETE' });
      expect(removed.status).toBe(200);
      expect(fs.existsSync(session.root)).toBe(false);

      const again = await fetch(`${uploadStarted.url}/api/upload/${session.id}`, { method: 'DELETE' });
      expect(again.status).toBe(404);
    });

    it('refuses methods the route does not implement', async () => {
      const session = await startSession();
      expect((await fetch(`${uploadStarted.url}/api/upload`)).status).toBe(405);
      expect((await fetch(`${uploadStarted.url}/api/upload/${session.id}`, { method: 'POST' })).status).toBe(405);
      expect((await fetch(`${uploadStarted.url}/api/upload/${session.id}/commit`)).status).toBe(405);
      expect((await fetch(`${uploadStarted.url}/api/upload/${session.id}/nope`)).status).toBe(404);
    });

    it('resolves only paths that stay inside the root', () => {
      const root = path.join(base, 'root');
      const backslash = String.fromCharCode(92);
      expect(resolveUploadPath(root, 'a/b.js')).toBe(path.join(root, 'a', 'b.js'));
      expect(resolveUploadPath(root, 'a' + backslash + 'b.js')).toBe(path.join(root, 'a', 'b.js'));
      expect(resolveUploadPath(root, 'a//b.js')).toBe(path.join(root, 'a', 'b.js'));
      expect(resolveUploadPath(root, '../x')).toBeNull();
      expect(resolveUploadPath(root, '/x')).toBeNull();
      expect(resolveUploadPath(root, 'C:/x')).toBeNull();
      expect(resolveUploadPath(root, 'a/../b')).toBeNull();
      expect(resolveUploadPath(root, '')).toBeNull();
    });
  });

  it('builds a Windows dialog script that cannot be broken out of', () => {
    const backslash = String.fromCharCode(92);
    const start = ['C:', 'Users', "o'brien", 'repo'].join(backslash);
    const folder = buildWindowsPickScript('folder', start);
    const file = buildWindowsPickScript('file', start);

    expect(folder).toContain('FolderBrowserDialog');
    expect(file).toContain('OpenFileDialog');
    // The path never appears literally in the script: it is base64.
    expect(folder).not.toContain(start);
    expect(folder).toContain(Buffer.from('folder', 'utf8').toString('base64'));
    expect(file).toContain(Buffer.from('file', 'utf8').toString('base64'));
    expect(folder).toContain(Buffer.from(start, 'utf8').toString('base64'));
    expect(folder).toContain('PROOFGATE_PICKED:');
    expect(folder).toContain('PROOFGATE_CANCELLED');
  });

  it('rejects unsupported methods', async () => {
    const response = await fetch(`${started.url}/api/health`, { method: 'POST' });
    expect(response.status).toBe(405);
  });
});
