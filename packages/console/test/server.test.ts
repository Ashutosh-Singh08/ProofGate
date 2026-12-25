import http from 'node:http';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import { startConsole, type StartedConsole } from '../src/server';
import type { GitRunner } from '../src/clone';
import { createHistoryStore } from '../src/history';
import {
  createUploadStore,
  MAX_UPLOAD_DEPTH,
  MAX_UPLOAD_FILE_BYTES,
  resolveUploadPath,
} from '../src/upload';

const fixture = path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln');

// Console tests must never write saved scans into the real home directory.
const TEST_SCANS_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-console-scans-'));
process.env.PROOFGATE_CONSOLE_SCANS_DIR = TEST_SCANS_DIR;
afterAll(() => {
  delete process.env.PROOFGATE_CONSOLE_SCANS_DIR;
  fs.rmSync(TEST_SCANS_DIR, { recursive: true, force: true });
});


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
    expect(await response.json()).toEqual({ ok: true, service: 'proofgate-console', hosted: false });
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




  describe('scan history and diff', () => {
    let historyStarted: StartedConsole;
    let workspace: string;
    let store: ReturnType<typeof createHistoryStore>;

    beforeAll(async () => {
      workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-history-route-'));
      store = createHistoryStore(path.join(workspace, 'history'));
      historyStarted = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [], history: store });
    });

    afterAll(async () => {
      await historyStarted.close();
      fs.rmSync(workspace, { recursive: true, force: true });
    });

    async function scan(body: Record<string, unknown> = {}): Promise<{ status: number; body: any }> {
      const response = await fetch(`${historyStarted.url}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ rootDir: fixture, ...body }),
      });
      return { status: response.status, body: await response.json() };
    }

    it('saves every scan unless asked not to, and lists them', async () => {
      const skipped = await scan({ saveHistory: false });
      expect(skipped.status).toBe(200);
      expect(skipped.body.historyId).toBeNull();
      expect(store.list().length).toBe(0);

      const saved = await scan();
      expect(typeof saved.body.historyId).toBe('string');

      const response = await fetch(`${historyStarted.url}/api/history?root=${encodeURIComponent(fixture)}`);
      const body = (await response.json()) as { entries: Array<{ id: string; findings: number }> };
      expect(response.status).toBe(200);
      expect(body.entries.length).toBe(1);
      expect(body.entries[0]!.id).toBe(saved.body.historyId);
      expect(body.entries[0]!.findings).toBe(saved.body.result.findings.length);
    });

    it('reads a saved scan back and diffs two scans', async () => {
      const one = await scan();
      const two = await scan();

      const loaded = await fetch(`${historyStarted.url}/api/history/${two.body.historyId}`);
      const loadedBody = (await loaded.json()) as { entry: { id: string }; result: { findings: unknown[] } };
      expect(loaded.status).toBe(200);
      expect(loadedBody.entry.id).toBe(two.body.historyId);
      expect(loadedBody.result.findings.length).toBe(two.body.result.findings.length);

      const diffResponse = await fetch(
        `${historyStarted.url}/api/diff?from=${one.body.historyId}&to=${two.body.historyId}`,
      );
      const diff = (await diffResponse.json()) as {
        added: unknown[];
        fixed: unknown[];
        changed: unknown[];
        unchanged: number;
      };
      expect(diffResponse.status).toBe(200);
      expect(diff.added).toEqual([]);
      expect(diff.fixed).toEqual([]);
      expect(diff.changed).toEqual([]);
      expect(diff.unchanged).toBe(one.body.result.findings.length);
    });

    it('deletes a saved scan', async () => {
      const saved = await scan();

      const removed = await fetch(`${historyStarted.url}/api/history/${saved.body.historyId}`, { method: 'DELETE' });
      expect(removed.status).toBe(200);

      expect((await fetch(`${historyStarted.url}/api/history/${saved.body.historyId}`)).status).toBe(404);
      expect(
        (await fetch(`${historyStarted.url}/api/history/${saved.body.historyId}`, { method: 'DELETE' })).status,
      ).toBe(404);
    });

    it('renders a report from a saved scan without scanning or saving again', async () => {
      const saved = await scan();
      const before = store.list().length;

      const sarif = await fetch(`${historyStarted.url}/api/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        // A path that is not a directory proves the saved result is rendered, not a new scan.
        body: JSON.stringify({ historyId: saved.body.historyId, format: 'sarif', rootDir: '/no/such/dir' }),
      });
      expect(sarif.status).toBe(200);
      expect(sarif.headers.get('content-type')).toContain('sarif+json');
      const sarifText = await sarif.text();
      expect(JSON.parse(sarifText)).toHaveProperty('runs');
      expect(sarifText).toContain(saved.body.result.findings[0].ruleId);

      const markdown = await fetch(`${historyStarted.url}/api/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ historyId: saved.body.historyId, format: 'markdown' }),
      });
      expect(markdown.status).toBe(200);
      expect(await markdown.text()).toContain('ProofGate');

      expect(store.list().length).toBe(before);

      const missing = await fetch(`${historyStarted.url}/api/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ historyId: 'missing-scan', format: 'sarif' }),
      });
      expect(missing.status).toBe(404);

      const foreign = await fetch(`${historyStarted.url}/api/report`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: 'http://evil.example' },
        body: JSON.stringify({ historyId: saved.body.historyId, format: 'sarif' }),
      });
      expect(foreign.status).toBe(403);
    });

    it('refuses what it cannot do', async () => {
      expect((await fetch(`${historyStarted.url}/api/diff?from=x`)).status).toBe(400);
      expect((await fetch(`${historyStarted.url}/api/diff?from=nope&to=nope`)).status).toBe(404);
      expect((await fetch(`${historyStarted.url}/api/history/bad%20id`)).status).toBe(400);
      expect((await fetch(`${historyStarted.url}/api/history/missing-scan`)).status).toBe(404);
      expect((await fetch(`${historyStarted.url}/api/history`, { method: 'POST' })).status).toBe(405);

      const foreign = await fetch(`${historyStarted.url}/api/history`, { headers: { origin: 'http://evil.example' } });
      expect(foreign.status).toBe(403);
    });
  });

  describe('scan options', () => {
    let optionsStarted: StartedConsole;
    let plainDir: string;

    beforeAll(async () => {
      // A directory that is not inside a git repository, so a range scan has to fall back.
      plainDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-options-'));
      fs.writeFileSync(
        path.join(plainDir, 'app.js'),
        'const query = "SELECT * FROM users WHERE id = " + req.query.id;\n',
      );
      optionsStarted = await startConsole({ port: 0, defaultRoot: fixture, fixtures: [] });
    });

    afterAll(async () => {
      await optionsStarted.close();
      fs.rmSync(plainDir, { recursive: true, force: true });
    });

    async function scan(
      body: Record<string, unknown> = {},
      rootDir: string = fixture,
    ): Promise<{ status: number; body: any }> {
      const response = await fetch(`${optionsStarted.url}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ rootDir, saveHistory: false, ...body }),
      });
      return { status: response.status, body: await response.json() };
    }

    it('runs only the rules it is given', async () => {
      const everything = await scan();
      const secretsOnly = await scan({ onlyRules: ['secrets'] });

      expect(secretsOnly.status).toBe(200);
      expect(secretsOnly.body.result.findings.length).toBeGreaterThan(0);
      expect(secretsOnly.body.result.findings.every((item: { ruleId: string }) => item.ruleId === 'secrets')).toBe(true);
      expect(secretsOnly.body.result.findings.length).toBeLessThan(everything.body.result.findings.length);
    });

    it('refuses a rule list it cannot use', async () => {
      for (const onlyRules of [[], ['no-such-rule'], 'secrets', [1], null]) {
        const response = await scan({ onlyRules });
        expect(response.status).toBe(400);
        expect(response.body.error).toMatch(/rule/);
        expect(response.body.result).toBeUndefined();
      }
      // An unknown id next to a good one is still refused: it would look like a narrower scan.
      expect((await scan({ onlyRules: ['secrets', 'sqli-typo'] })).status).toBe(400);
    });

    it('accepts context caps and refuses the ones that are not whole numbers in range', async () => {
      expect((await scan({ maxFiles: 200, maxDepth: 3 })).status).toBe(200);

      for (const maxFiles of [0, -1, 1.5, 5_001, Number.NaN, '40', null]) {
        const response = await scan({ maxFiles });
        expect(response.status).toBe(400);
        expect(response.body.error).toContain('maxFiles');
      }
      for (const maxDepth of [0, 2.5, 65, '5']) {
        const response = await scan({ maxDepth });
        expect(response.status).toBe(400);
        expect(response.body.error).toContain('maxDepth');
      }
    });

    it('refuses a ref that git could read as an option', async () => {
      for (const ref of ['--upload-pack=touch /tmp/x', '-q', 'a..b', 'has space', '', 'x'.repeat(201)]) {
        const base = await scan({ mode: 'range', baseRef: ref });
        expect(base.status).toBe(400);
        expect(base.body.error).toContain('baseRef');

        const head = await scan({ mode: 'range', headRef: ref });
        expect(head.status).toBe(400);
        expect(head.body.error).toContain('headRef');
      }

      expect((await scan({ mode: 'range', baseRef: 'HEAD~1', headRef: 'origin/main' })).status).toBe(200);
    });

    it('says a range scan fell back to a full scan when git cannot answer', async () => {
      const response = await scan({ mode: 'range' }, plainDir);

      expect(response.status).toBe(200);
      expect(response.body.result.mode).toBe('full');
      expect(
        (response.body.result.warnings as string[]).some((warning) => warning.includes('falling back to a full scan')),
      ).toBe(true);
      expect(response.body.historyId).toBeNull();
    });
  });

  describe('POST /api/decide', () => {
    let decideStarted: StartedConsole;
    let repo: string;

    beforeAll(async () => {
      repo = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-decide-'));
      fs.cpSync(fixture, repo, { recursive: true });
      decideStarted = await startConsole({ port: 0, defaultRoot: repo, fixtures: [] });
    });

    afterAll(async () => {
      await decideStarted.close();
      fs.rmSync(repo, { recursive: true, force: true });
    });

    interface FindingRow {
      id: string;
      cwe: string;
      filePath: string;
      symbolName: string;
      astHash: string;
      gateAction: string;
      decisionId?: string;
    }

    async function scanRepo(): Promise<{ findings: FindingRow[]; decisionSummary: { suppressed: number } }> {
      const response = await fetch(`${decideStarted.url}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ rootDir: repo, saveHistory: false }),
      });
      const body = (await response.json()) as {
        result: { findings: FindingRow[]; decisionSummary: { suppressed: number } };
      };
      return body.result;
    }

    async function post(body: unknown, headers: Record<string, string> = {}): Promise<{ status: number; body: any }> {
      const response = await fetch(`${decideStarted.url}/api/decide`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: typeof body === 'string' ? body : JSON.stringify(body),
      });
      return { status: response.status, body: await response.json() };
    }

    it('records a decision in the repository and the next scan shows the finding as PASS', async () => {
      const before = await scanRepo();
      const finding = before.findings[0]!;
      expect(finding.gateAction).not.toBe('PASS');

      const recorded = await post({
        rootDir: repo,
        findingId: finding.id,
        rationale: '  internal admin route, reachable only from the VPN  ',
        by: 'sec-review',
      });
      expect(recorded.status).toBe(200);
      expect(recorded.body.decision.decisionType).toBe('accepted_risk');
      expect(recorded.body.decision.ruleCwe).toBe(finding.cwe);
      expect(recorded.body.decision.filePath).toBe(finding.filePath);
      expect(recorded.body.decision.symbolName).toBe(finding.symbolName);
      expect(recorded.body.decision.astHash).toBe(finding.astHash);
      expect(recorded.body.decision.rationale).toBe('internal admin route, reachable only from the VPN');
      expect(recorded.body.decision.decidedBy).toBe('sec-review');
      expect(recorded.body.decision.status).toBe('active');
      expect(recorded.body.decision.expiresAt).toBeNull();
      expect(recorded.body.file).toBe(path.join(repo, '.proofgate', 'decisions.json'));

      const stored = JSON.parse(fs.readFileSync(recorded.body.file, 'utf8'));
      expect(stored.schemaVersion).toBe(1);
      expect(stored.decisions.length).toBe(1);

      // The finding is still reported; it is the gate action that changes.
      const after = await scanRepo();
      expect(after.findings.length).toBe(before.findings.length);
      const decided = after.findings.find((item) => item.id === finding.id)!;
      expect(decided.gateAction).toBe('PASS');
      expect(decided.decisionId).toBe(recorded.body.decision.id);
      expect(after.decisionSummary.suppressed).toBe(1);
    });

    it('takes an expiry the way the CLI does', async () => {
      const finding = (await scanRepo()).findings.find((item) => item.decisionId === undefined)!;
      const recorded = await post({
        rootDir: repo,
        findingId: finding.id,
        rationale: 'time-boxed while the route is rewritten',
        decisionType: 'false_positive',
        expires: 'in 10d',
      });
      expect(recorded.status).toBe(200);
      expect(recorded.body.decision.decisionType).toBe('false_positive');
      const expiresAt = new Date(recorded.body.decision.expiresAt).getTime();
      const days = (expiresAt - Date.now()) / 86_400_000;
      expect(days).toBeGreaterThan(9.9);
      expect(days).toBeLessThan(10.1);

      expect((await post({ rootDir: repo, findingId: finding.id, rationale: 'x', expires: 'someday' })).status).toBe(400);
    });

    it('refuses what it cannot do and writes nothing', async () => {
      const file = path.join(repo, '.proofgate', 'decisions.json');
      const before = (JSON.parse(fs.readFileSync(file, 'utf8')) as { decisions: unknown[] }).decisions.length;
      const finding = (await scanRepo()).findings[0]!;

      const cases: Array<[unknown, number, RegExp]> = [
        [{ rootDir: repo, findingId: finding.id }, 400, /reason/],
        [{ rootDir: repo, findingId: finding.id, rationale: '   ' }, 400, /reason/],
        [{ rootDir: repo, findingId: finding.id, rationale: 'x'.repeat(1001) }, 400, /longer/],
        [{ rootDir: repo, findingId: finding.id, rationale: 'x', decisionType: 'nope' }, 400, /decision type/],
        [{ rootDir: repo, findingId: finding.id, rationale: 'x', by: 'y'.repeat(101) }, 400, /name/],
        [{ rootDir: repo, rationale: 'x' }, 400, /findingId/],
        [{ rootDir: repo, findingId: 'no such finding', rationale: 'x' }, 404, /no finding/],
        [{ rootDir: `${repo}-missing`, findingId: finding.id, rationale: 'x' }, 400, /not a directory/],
        [{ findingId: finding.id, rationale: 'x' }, 400, /rootDir/],
        ['not json', 400, /JSON/],
        [[], 400, /JSON object/],
      ];
      for (const [body, status, message] of cases) {
        const response = await post(body);
        expect(response.status).toBe(status);
        expect(response.body.error).toMatch(message);
      }

      expect((await fetch(`${decideStarted.url}/api/decide`)).status).toBe(405);
      const foreign = await post(
        { rootDir: repo, findingId: finding.id, rationale: 'x' },
        { origin: 'http://evil.example' },
      );
      expect(foreign.status).toBe(403);

      const stored = JSON.parse(fs.readFileSync(file, 'utf8')) as { decisions: unknown[] };
      expect(stored.decisions.length).toBe(before);
    });

    it('says so when the code no longer has the finding', async () => {
      const finding = (await scanRepo()).findings.find((item) => item.decisionId === undefined)!;
      fs.rmSync(path.join(repo, finding.filePath));

      const response = await post({ rootDir: repo, findingId: finding.id, rationale: 'x' });
      expect(response.status).toBe(404);
      expect(response.body.error).toContain('scan again');
    });
  });

  describe('GET /api/tree and GET /api/file', () => {
    let filesStarted: StartedConsole;
    let workspace: string;
    let outside: string;

    beforeAll(async () => {
      workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-files-route-'));
      outside = path.join(path.dirname(workspace), 'proofgate-outside.txt');
      fs.mkdirSync(path.join(workspace, 'src'), { recursive: true });
      fs.mkdirSync(path.join(workspace, 'node_modules', 'pkg'), { recursive: true });
      fs.writeFileSync(path.join(workspace, 'src', 'app.js'), 'const a = 1;\nconst secret = "AKIA";\n');
      fs.writeFileSync(path.join(workspace, 'README.md'), '# demo\n');
      fs.writeFileSync(path.join(workspace, 'big.txt'), 'x'.repeat(600 * 1024));
      fs.writeFileSync(path.join(workspace, 'binary.bin'), Buffer.from([1, 0, 2]));
      fs.writeFileSync(path.join(workspace, 'node_modules', 'pkg', 'index.js'), '1');
      fs.writeFileSync(outside, 'not yours');

      filesStarted = await startConsole({ port: 0, defaultRoot: workspace, fixtures: [] });
    });

    afterAll(async () => {
      await filesStarted.close();
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(outside, { force: true });
    });

    function fileUrl(target: string, root?: string): string {
      const query = `path=${encodeURIComponent(target)}${root ? `&root=${encodeURIComponent(root)}` : ''}`;
      return `${filesStarted.url}/api/file?${query}`;
    }

    it('lists the repository files without the dependency folders', async () => {
      const response = await fetch(`${filesStarted.url}/api/tree`);
      const body = (await response.json()) as {
        root: string;
        files: Array<{ path: string }>;
        truncated: boolean;
      };

      expect(response.status).toBe(200);
      expect(body.root).toBe(path.resolve(workspace));
      expect(body.files.map((file) => file.path)).toEqual([
        'README.md',
        'big.txt',
        'binary.bin',
        'src/app.js',
      ]);
      expect(body.truncated).toBe(false);
    });

    it('reads a text file and reports what it cannot show', async () => {
      const ok = await fetch(fileUrl(path.join(workspace, 'src', 'app.js'), workspace));
      const okBody = (await ok.json()) as { relative: string; content: string; binary: boolean };
      expect(ok.status).toBe(200);
      expect(okBody.relative).toBe('src/app.js');
      expect(okBody.content).toContain('const secret');
      expect(okBody.binary).toBe(false);

      const big = await fetch(fileUrl(path.join(workspace, 'big.txt'), workspace));
      expect(big.status).toBe(200);
      expect(((await big.json()) as { truncated: boolean }).truncated).toBe(true);

      const binary = await fetch(fileUrl(path.join(workspace, 'binary.bin'), workspace));
      expect(binary.status).toBe(200);
      expect(((await binary.json()) as { binary: boolean }).binary).toBe(true);
    });

    it('refuses a file outside the repository, a folder and a missing file', async () => {
      expect((await fetch(fileUrl(outside, workspace))).status).toBe(403);
      expect((await fetch(fileUrl(workspace, workspace))).status).toBe(400);
      expect((await fetch(fileUrl(path.join(workspace, 'nope.txt'), workspace))).status).toBe(404);
    });

    it('refuses a foreign origin and a method other than GET', async () => {
      const foreign = await fetch(`${filesStarted.url}/api/tree`, { headers: { origin: 'http://evil.example' } });
      expect(foreign.status).toBe(403);

      const foreignFile = await fetch(fileUrl(path.join(workspace, 'README.md'), workspace), {
        headers: { origin: 'http://evil.example' },
      });
      expect(foreignFile.status).toBe(403);

      expect((await fetch(`${filesStarted.url}/api/file`, { method: 'POST' })).status).toBe(405);
      expect((await fetch(`${filesStarted.url}/api/tree`, { method: 'POST' })).status).toBe(405);
    });
  });

  describe('POST /api/clone', () => {
    let cloneStarted: StartedConsole;
    let workspace: string;
    let cloneBase: string;
    let gitCalls: string[][];

    beforeAll(async () => {
      workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-clone-route-'));
      cloneBase = path.join(workspace, 'clones');
      gitCalls = [];

      // A stand-in for git: writes a small repository where the clone should go.
      const runner: GitRunner = async (args) => {
        gitCalls.push(args);
        if (args.includes('clone')) {
          const destination = args[args.length - 1] as string;
          fs.mkdirSync(path.join(destination, 'src'), { recursive: true });
          fs.writeFileSync(path.join(destination, 'src', 'app.js'), 'const app = true;');
          return { stdout: '', stderr: '' };
        }
        if (args.includes('--abbrev-ref')) return { stdout: ['main', ''].join(String.fromCharCode(10)), stderr: '' };
        return { stdout: ['deadbeef', ''].join(String.fromCharCode(10)), stderr: '' };
      };

      cloneStarted = await startConsole({
        port: 0,
        defaultRoot: workspace,
        fixtures: [],
        cloneBaseDir: cloneBase,
        cloneGit: runner,
      });
    });

    afterAll(async () => {
      await cloneStarted.close();
      fs.rmSync(workspace, { recursive: true, force: true });
    });

    async function clone(body: unknown, init: RequestInit = {}): Promise<{ status: number; body: any }> {
      const response = await fetch(`${cloneStarted.url}/api/clone`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
        body: JSON.stringify(body),
        ...init,
      });
      return { status: response.status, body: await response.json() };
    }

    it('clones a public link into the clone directory and answers with what to scan', async () => {
      const { status, body } = await clone({ url: 'https://github.com/owner/repo.git' });

      expect(status).toBe(200);
      expect(body.url).toBe('https://github.com/owner/repo');
      expect(body.host).toBe('github.com');
      expect(body.name).toBe('repo');
      expect(body.branch).toBe('main');
      expect(body.commit).toBe('deadbeef');
      expect(body.files).toBe(1);
      expect(path.dirname(body.rootDir)).toBe(path.resolve(cloneBase));
      expect(fs.existsSync(path.join(body.rootDir, 'src', 'app.js'))).toBe(true);

      const scan = await fetch(`${cloneStarted.url}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ rootDir: body.rootDir }),
      });
      expect(scan.status).toBe(200);
    });

    it('refuses links it does not accept before git runs', async () => {
      const before = gitCalls.length;

      expect((await clone({ url: 'git@github.com:owner/repo.git' })).status).toBe(400);
      expect((await clone({ url: 'https://example.com/owner/repo' })).status).toBe(400);
      expect((await clone({ url: 'https://user:secret@github.com/owner/repo' })).status).toBe(400);
      expect((await clone({ url: 42 })).status).toBe(400);
      expect((await clone(undefined, { body: 'not json' })).status).toBe(400);
      expect((await clone([1, 2, 3])).status).toBe(400);

      expect(gitCalls.length).toBe(before);
    });

    it('refuses a foreign origin and a method other than POST', async () => {
      const foreign = await clone(
        { url: 'https://github.com/owner/repo' },
        { headers: { origin: 'http://evil.example' } },
      );
      expect(foreign.status).toBe(403);

      const own = await clone({ url: 'https://github.com/owner/repo' }, { headers: { origin: cloneStarted.url } });
      expect(own.status).toBe(200);

      expect((await fetch(`${cloneStarted.url}/api/clone`)).status).toBe(405);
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

  describe('POST /api/locate', () => {
    let locateStarted: StartedConsole;
    let workspace: string;
    let head: (content: string) => string;

    beforeAll(async () => {
      workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-locate-'));
      const first = path.join(workspace, 'one', 'my-repo', 'src');
      const second = path.join(workspace, 'two', 'my-repo', 'src');
      fs.mkdirSync(first, { recursive: true });
      fs.mkdirSync(second, { recursive: true });
      fs.writeFileSync(path.join(first, 'app.js'), 'const first = 1;');
      fs.writeFileSync(path.join(first, 'extra.txt'), 'extra');
      fs.writeFileSync(path.join(second, 'app.js'), 'const other = 2;');
      fs.mkdirSync(path.join(workspace, 'three'), { recursive: true });
      fs.writeFileSync(path.join(workspace, 'three', 'unique.txt'), 'unique file');

      locateStarted = await startConsole({
        port: 0,
        defaultRoot: workspace,
        fixtures: [],
        locateRoots: [workspace],
      });
    });

    afterAll(async () => {
      await locateStarted.close();
      fs.rmSync(workspace, { recursive: true, force: true });
    });

    head = (content: string) => Buffer.from(content, 'utf8').subarray(0, 1024).toString('hex');

    async function locate(body: unknown, init: RequestInit = {}): Promise<{ status: number; body: any }> {
      const response = await fetch(`${locateStarted.url}/api/locate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
        body: JSON.stringify(body),
        ...init,
      });
      return { status: response.status, body: await response.json() };
    }

    it('refuses two copies that both match instead of picking one', async () => {
      const { status, body } = await locate({
        kind: 'folder',
        name: 'my-repo',
        samples: [{ path: 'src/app.js', size: 16, head: head('const first = 1;') }],
      });
      // Both copies hold a 16-byte src/app.js, so only the content tells them apart:
      // with the head of one of them the match is exact, without it they are ambiguous.
      const withoutHead = await locate({
        kind: 'folder',
        name: 'my-repo',
        samples: [{ path: 'src/app.js', size: 16 }],
      });
      expect(withoutHead.status).toBe(409);
      expect(withoutHead.body.status).toBe('ambiguous');
      expect(withoutHead.body.candidates).toHaveLength(2);
      expect(status).toBe(200);
      expect(body.status).toBe('found');
      expect(body.path).toBe(path.join(workspace, 'one', 'my-repo'));
      expect(body.folder).toBe(body.path);
      expect(body.complete).toBe(true);
    });

    it('answers 404 when nothing matches, including a sample with the wrong size', async () => {
      const missing = await locate({
        kind: 'folder',
        name: 'my-repo',
        samples: [{ path: 'src/app.js', size: 16, head: head('const third = 3;') }],
      });
      expect(missing.status).toBe(404);
      expect(missing.body.status).toBe('not-found');

      const wrongSize = await locate({
        kind: 'folder',
        name: 'my-repo',
        samples: [{ path: 'src/app.js', size: 999, head: head('const first = 1;') }],
      });
      expect(wrongSize.status).toBe(404);

      const unknownName = await locate({ kind: 'folder', name: 'nope', samples: [{ path: 'a', size: 1 }] });
      expect(unknownName.status).toBe(404);
    });

    it('finds a file and answers with the folder that contains it', async () => {
      const { status, body } = await locate({
        kind: 'file',
        name: 'unique.txt',
        size: 'unique file'.length,
        head: head('unique file'),
      });
      expect(status).toBe(200);
      expect(body.path).toBe(path.join(workspace, 'three', 'unique.txt'));
      expect(body.folder).toBe(path.join(workspace, 'three'));
    });

    it('uses the files the browser listed as extra evidence', async () => {
      const samples = [{ path: 'src/app.js', size: 16, head: head('const first = 1;') }];

      const found = await locate({
        kind: 'folder',
        name: 'my-repo',
        samples,
        entries: [{ path: 'src/extra.txt', size: 'extra'.length }],
      });
      expect(found.status).toBe(200);
      expect(found.body.path).toBe(path.join(workspace, 'one', 'my-repo'));

      const wrongSize = await locate({
        kind: 'folder',
        name: 'my-repo',
        samples,
        entries: [{ path: 'src/extra.txt', size: 999 }],
      });
      expect(wrongSize.status).toBe(404);
      expect(wrongSize.body.status).toBe('not-found');
    });

    it('refuses a body that is not a JSON object', async () => {
      const broken = await locate(undefined, { body: 'not json' });
      expect(broken.status).toBe(400);

      expect((await locate([1, 2, 3])).status).toBe(400);
      expect((await locate(null)).status).toBe(400);
    });

    it('rejects malformed requests', async () => {
      expect((await locate({ kind: 'folder', name: 'x' })).status).toBe(400);
      expect((await locate({ kind: 'folder', name: '../x', samples: [{ path: 'a', size: 1 }] })).status).toBe(400);
      expect((await locate({ kind: 'device', name: 'x' })).status).toBe(400);
      expect((await locate({ kind: 'file', name: '' })).status).toBe(400);
    });

    it('refuses a foreign origin and a method other than POST', async () => {
      const request = {
        kind: 'file' as const,
        name: 'unique.txt',
        size: 'unique file'.length,
        head: head('unique file'),
      };
      const foreign = await locate(request, { headers: { origin: 'http://evil.example' } });
      expect(foreign.status).toBe(403);

      const own = await locate(request, { headers: { origin: locateStarted.url } });
      expect(own.status).toBe(200);

      expect((await fetch(`${locateStarted.url}/api/locate`)).status).toBe(405);
    });
  });

  it('rejects unsupported methods', async () => {
    const response = await fetch(`${started.url}/api/health`, { method: 'POST' });
    expect(response.status).toBe(405);
  });
});
