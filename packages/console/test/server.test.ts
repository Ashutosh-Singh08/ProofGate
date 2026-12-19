import http from 'node:http';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startConsole, type StartedConsole } from '../src/server';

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
      expect.arrayContaining(['sqli', 'nosqli', 'auth', 'cmd-exec']),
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

    const finding = result.findings[0];
    expect(finding.attackPath.length).toBeGreaterThan(1);
    expect(finding.remediation.length).toBeGreaterThan(0);
    expect(finding.astHash).toMatch(/^[a-f0-9]{64}$/);
  });

  it('supports rule filtering', async () => {
    const { body } = await postJson('/api/scan', { rootDir: fixture, mode: 'full', onlyRules: ['sqli'] });
    expect(body.result.findings.length).toBeGreaterThan(0);
    expect(body.result.findings.every((finding: { ruleId: string }) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('rejects a path that is not a directory', async () => {
    const { status, body } = await postJson('/api/scan', { rootDir: path.join(fixture, 'package.json') });
    expect(status).toBe(400);
    expect(body.error).toContain('not a directory');
  });

  it('rejects unsupported methods', async () => {
    const response = await fetch(`${started.url}/api/health`, { method: 'POST' });
    expect(response.status).toBe(405);
  });
});
