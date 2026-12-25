import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { startConsole, type StartedConsole } from '../src/server';
import { createUploadStore } from '../src/upload';

// Every test here uploads a fixture and runs the real engine several times.
vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');
const TOKEN = 'the-shared-secret';

const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-console-hosted-'));
let started: StartedConsole;

beforeAll(async () => {
  started = await startConsole({
    port: 0,
    hosted: true,
    token: TOKEN,
    uploads: createUploadStore(path.join(workspace, 'uploads')),
    cloneBaseDir: path.join(workspace, 'clones'),
    historyBaseDir: path.join(workspace, 'scans'),
    scansPerHour: 2,
  });
});

afterAll(async () => {
  await started.close();
  fs.rmSync(workspace, { recursive: true, force: true });
});

/** A tiny client so each visitor keeps its own session cookie. */
function visitor(base: StartedConsole = started) {
  let cookie = '';
  return {
    async request(route: string, init: RequestInit = {}): Promise<Response> {
      const headers = new Headers(init.headers);
      if (cookie) headers.set('cookie', cookie);
      const response = await fetch(`${base.url}${route}`, { ...init, headers });
      const setCookie = response.headers.get('set-cookie');
      if (setCookie) cookie = setCookie.split(';')[0] ?? '';
      return response;
    },
    get cookie(): string {
      return cookie;
    },
  };
}

async function postJson(client: ReturnType<typeof visitor>, route: string, payload: unknown): Promise<Response> {
  return client.request(route, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

async function unlock(client: ReturnType<typeof visitor>, token = TOKEN): Promise<Response> {
  return postJson(client, '/api/session', { token });
}

/** Uploads the fixture folder and returns the directory the server made for it. */
async function uploadFixture(client: ReturnType<typeof visitor>): Promise<string> {
  const start = await client.request('/api/upload', { method: 'POST' });
  expect(start.status).toBe(200);
  const session = (await start.json()) as { id: string };

  const stack = [fixture];
  while (stack.length > 0) {
    const directory = stack.pop() as string;
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
        continue;
      }
      const relative = path.relative(fixture, full).split(path.sep).join('/');
      const put = await client.request(`/api/upload/${session.id}?path=${encodeURIComponent(relative)}`, {
        method: 'PUT',
        body: fs.readFileSync(full),
      });
      expect(put.status).toBe(200);
    }
  }

  const commit = await client.request(`/api/upload/${session.id}/commit`, { method: 'POST' });
  expect(commit.status).toBe(200);
  const summary = (await commit.json()) as { rootDir: string; files: number };
  expect(summary.files).toBeGreaterThan(0);
  return summary.rootDir;
}

describe('hosted console', () => {
  it('refuses to start without an access token', async () => {
    await expect(startConsole({ port: 0, hosted: true })).rejects.toThrow(/access token/u);
  });

  it('says it is hosted, needs a token and offers no local folder', async () => {
    const response = await fetch(`${started.url}/api/meta`);
    const body = (await response.json()) as {
      hosted: boolean;
      authRequired: boolean;
      authenticated: boolean;
      defaultRoot: string | null;
      fixtures: string[];
      rules: unknown[];
    };

    expect(response.status).toBe(200);
    expect(body.hosted).toBe(true);
    expect(body.authRequired).toBe(true);
    expect(body.authenticated).toBe(false);
    expect(body.defaultRoot).toBeNull();
    expect(body.fixtures).toEqual([]);
    expect(body.rules.length).toBeGreaterThan(0);
  });

  it('answers the page without a session', async () => {
    const response = await fetch(`${started.url}/`);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/html');
  });

  it('refuses every scan route without a session', async () => {
    const scan = await fetch(`${started.url}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ rootDir: fixture }),
    });
    expect(scan.status).toBe(401);

    const roots = await fetch(`${started.url}/api/roots`);
    expect(roots.status).toBe(401);
  });

  it('refuses a wrong token and accepts the right one', async () => {
    const client = visitor();
    const wrong = await unlock(client, 'not-the-secret');
    expect(wrong.status).toBe(401);
    expect(client.cookie).toBe('');

    const right = await unlock(client);
    expect(right.status).toBe(200);
    expect(client.cookie).toContain('pg_console_sid=');

    const meta = await client.request('/api/meta');
    expect(((await meta.json()) as { authenticated: boolean }).authenticated).toBe(true);
  });

  it('turns off the routes that read the machine it runs on', async () => {
    const client = visitor();
    await unlock(client);

    const browse = await client.request(`/api/browse?path=${encodeURIComponent(fixture)}`);
    expect(browse.status).toBe(404);
    expect(((await browse.json()) as { error: string }).error).toMatch(/folder browser/u);

    const locate = await postJson(client, '/api/locate', { kind: 'file', name: 'a.js', size: 1, head: '00' });
    expect(locate.status).toBe(404);

    const decide = await postJson(client, '/api/decide', { rootDir: fixture, findingId: 'x', rationale: 'y' });
    expect(decide.status).toBe(404);
  });

  it('scans what the visitor uploaded, and nothing else', async () => {
    const client = visitor();
    await unlock(client);
    const rootDir = await uploadFixture(client);

    const roots = await client.request('/api/roots');
    const listed = (await roots.json()) as { roots: Array<{ rootDir: string; kind: string }> };
    expect(listed.roots).toEqual([expect.objectContaining({ rootDir, kind: 'upload' })]);

    const scan = await postJson(client, '/api/scan', { rootDir, mode: 'full' });
    expect(scan.status).toBe(200);
    const body = (await scan.json()) as { result: { rootDir: string; filesRead: number }; historyId: string };
    expect(body.result.rootDir).toBe(rootDir);
    expect(body.result.filesRead).toBeGreaterThan(0);
    expect(body.historyId).toBeTruthy();

    const tree = await client.request(`/api/tree?root=${encodeURIComponent(rootDir)}`);
    expect(tree.status).toBe(200);
    const listed2 = (await tree.json()) as { files: Array<{ path: string }> };
    expect(listed2.files.length).toBeGreaterThan(0);

    // The viewer is asked for an absolute path inside the session's own directory.
    const firstFile = listed2.files[0]?.path ?? '';
    const file = await client.request(
      `/api/file?path=${encodeURIComponent(`${rootDir}/${firstFile}`)}&root=${encodeURIComponent(rootDir)}`,
    );
    expect(file.status).toBe(200);

    // A directory this session never brought: refused, even though it exists on the server.
    const stranger = await postJson(client, '/api/scan', { rootDir: fixture, mode: 'full' });
    expect(stranger.status).toBe(403);

    const strangerTree = await client.request(`/api/tree?root=${encodeURIComponent(fixture)}`);
    expect(strangerTree.status).toBe(403);
  });

  it('keeps saved scans per session', async () => {
    const first = visitor();
    await unlock(first);
    const rootDir = await uploadFixture(first);
    const scan = await postJson(first, '/api/scan', { rootDir, mode: 'full' });
    expect(scan.status).toBe(200);
    const { historyId } = (await scan.json()) as { historyId: string };

    const second = visitor();
    await unlock(second);
    const other = await second.request(`/api/history/${encodeURIComponent(historyId)}`);
    expect(other.status).toBe(404);

    const mine = await first.request(`/api/history/${encodeURIComponent(historyId)}`);
    expect(mine.status).toBe(200);
  });

  it('stops a session that scans too often', async () => {
    const client = visitor();
    await unlock(client);
    const rootDir = await uploadFixture(client);

    const first = await postJson(client, '/api/scan', { rootDir, mode: 'full' });
    expect(first.status).toBe(200);
    const second = await postJson(client, '/api/scan', { rootDir, mode: 'full' });
    expect(second.status).toBe(200);
    const third = await postJson(client, '/api/scan', { rootDir, mode: 'full' });
    expect(third.status).toBe(429);
    expect(((await third.json()) as { error: string }).error).toMatch(/scans for the hour/u);
  });

  it('ends the session on sign-out and takes what it brought with it', async () => {
    const client = visitor();
    await unlock(client);
    const rootDir = await uploadFixture(client);
    const scan = await postJson(client, '/api/scan', { rootDir, mode: 'full' });
    expect(scan.status).toBe(200);

    const sessionId = client.cookie.split('=')[1] ?? '';
    expect(sessionId.length).toBeGreaterThan(0);
    expect(fs.existsSync(rootDir)).toBe(true);

    const out = await client.request('/api/session', { method: 'DELETE' });
    expect(out.status).toBe(200);

    const after = await client.request('/api/roots');
    expect(after.status).toBe(401);
    expect(fs.existsSync(rootDir)).toBe(false);
    expect(fs.existsSync(path.join(workspace, 'scans', sessionId))).toBe(false);
  });

  it('deletes an upload once it is older than the retention window', async () => {
    const aging = await startConsole({
      port: 0,
      hosted: true,
      token: TOKEN,
      uploads: createUploadStore(path.join(workspace, 'uploads-aging')),
      cloneBaseDir: path.join(workspace, 'clones-aging'),
      historyBaseDir: path.join(workspace, 'scans-aging'),
      rootRetentionMs: 1,
      sweepIntervalMs: 20,
    });

    try {
      const client = visitor(aging);
      await unlock(client);
      const rootDir = await uploadFixture(client);
      expect(fs.existsSync(rootDir)).toBe(true);

      const deadline = Date.now() + 10_000;
      let listed: string[] = [];
      while (Date.now() < deadline) {
        const roots = await client.request('/api/roots');
        listed = ((await roots.json()) as { roots: Array<{ rootDir: string }> }).roots.map((entry) => entry.rootDir);
        if (listed.length === 0 && !fs.existsSync(rootDir)) break;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }

      expect(listed).toEqual([]);
      expect(fs.existsSync(rootDir)).toBe(false);
    } finally {
      await aging.close();
    }
  });
});
