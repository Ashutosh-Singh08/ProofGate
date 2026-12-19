import fs from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { URI } from 'vscode-uri';
import {
  StreamMessageReader,
  StreamMessageWriter,
  createConnection,
  createMessageConnection,
  type MessageConnection,
} from 'vscode-languageserver/node';
import type { CodeAction, Diagnostic, PublishDiagnosticsParams } from 'vscode-languageserver';
import type { Finding } from '@proofgate/types';
import { afterEach, describe, expect, it } from 'vitest';
import { startServer, type ServerHandle } from '../src/server';
import type { GateStatusPayload, VerifyFixResult } from '../src/protocol';
import { makeRepo, removeRepo, vulnerableRepoFiles } from './helpers';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

interface Harness {
  client: MessageConnection;
  server: ServerHandle;
  logs: string[];
  published: PublishDiagnosticsParams[];
  waitForDiagnostics(uri: string, timeoutMs?: number): Promise<PublishDiagnosticsParams>;
  dispose(): void;
}

function normalize(uri: string): string {
  const filePath = URI.parse(uri).fsPath;
  return process.platform === 'win32' ? filePath.toLowerCase() : filePath;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Start the real server over two in-memory streams and a real message connection. */
async function startHarness(root: string): Promise<Harness> {
  const clientToServer = new PassThrough();
  const serverToClient = new PassThrough();

  const serverConnection = createConnection(
    new StreamMessageReader(clientToServer),
    new StreamMessageWriter(serverToClient),
  );
  const server = startServer(serverConnection);
  serverConnection.listen();

  const client = createMessageConnection(
    new StreamMessageReader(serverToClient),
    new StreamMessageWriter(clientToServer),
  );

  const logs: string[] = [];
  const published: PublishDiagnosticsParams[] = [];
  const waiters: Array<{ uri: string; resolve(value: PublishDiagnosticsParams): void }> = [];

  client.onNotification('window/logMessage', (params: { message?: string }) => {
    logs.push(params.message ?? '');
  });
  client.onNotification('window/showMessage', (params: { message?: string }) => {
    logs.push(params.message ?? '');
  });
  client.onNotification('textDocument/publishDiagnostics', (params: PublishDiagnosticsParams) => {
    published.push(params);
    for (let index = waiters.length - 1; index >= 0; index -= 1) {
      const waiter = waiters[index]!;
      if (normalize(waiter.uri) === normalize(params.uri)) {
        waiters.splice(index, 1);
        waiter.resolve(params);
      }
    }
  });

  client.listen();

  const rootUri = URI.file(root).toString();
  await client.sendRequest('initialize', {
    processId: process.pid,
    rootUri,
    workspaceFolders: [{ uri: rootUri, name: 'fixture' }],
    capabilities: {},
  });
  await client.sendNotification('initialized', {});

  return {
    client,
    server,
    logs,
    published,
    waitForDiagnostics(uri: string, timeoutMs = 30_000): Promise<PublishDiagnosticsParams> {
      const already = published.find((entry) => normalize(entry.uri) === normalize(uri));
      if (already) return Promise.resolve(already);

      return new Promise<PublishDiagnosticsParams>((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error(`no publishDiagnostics for ${uri} within ${timeoutMs}ms`));
        }, timeoutMs);
        waiters.push({
          uri,
          resolve: (params) => {
            clearTimeout(timer);
            resolve(params);
          },
        });
      });
    },
    dispose(): void {
      server.dispose();
      client.dispose();
      serverConnection.dispose();
      clientToServer.end();
      serverToClient.end();
    },
  };
}

describe('proofgate language server (in-process, real message connection)', () => {
  it('opens without analysing, analyses on save, and serves code actions and custom requests', async () => {
    const root = makeRepo(vulnerableRepoFiles());
    dirs.push(root);

    const harness = await startHarness(root);
    const uri = URI.file(path.join(root, 'src', 'app.js')).toString();
    const text = fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8');

    try {
      // --- didOpen and didChange must NOT trigger analysis ----------------
      await harness.client.sendNotification('textDocument/didOpen', {
        textDocument: { uri, languageId: 'javascript', version: 1, text },
      });
      await sleep(400);
      expect(harness.published).toEqual([]);

      // The server declares no change sync kind; a stray didChange must not
      // start a scan either.
      await harness.client.sendNotification('textDocument/didChange', {
        textDocument: { uri, version: 2 },
        contentChanges: [{ text: `${text}\n// typed\n` }],
      });
      await sleep(400);
      expect(harness.published).toEqual([]);

      // --- didSave triggers exactly one debounced scan --------------------
      const started = Date.now();
      const pending = harness.waitForDiagnostics(uri);
      await harness.client.sendNotification('textDocument/didSave', { textDocument: { uri, text } });
      const params = await pending;
      const latencyMs = Date.now() - started;
      console.log(`[lsp] didSave -> publishDiagnostics latency: ${latencyMs} ms`);

      expect(params.diagnostics.length).toBeGreaterThan(0);
      expect(params.diagnostics.every((entry) => entry.source === 'proofgate')).toBe(true);

      // The SQL-injection finding of this fixture is anchored at the sink in
      // src/db.js, so that document gets its own publication.
      const dbUri = URI.file(path.join(root, 'src', 'db.js')).toString();
      const dbParams = await harness.waitForDiagnostics(dbUri);
      const sqli = dbParams.diagnostics.find(
        (entry) => (entry.data as { ruleId?: string } | undefined)?.ruleId === 'sqli',
      ) as Diagnostic | undefined;
      expect(sqli).toBeDefined();
      const diagnostic = sqli as Diagnostic;
      expect(diagnostic.source).toBe('proofgate');
      expect(diagnostic.message).toContain('CWE-89');
      expect(diagnostic.message).toContain('rule sqli');
      expect((diagnostic.data as { gateAction: string }).gateAction).toBe('BLOCK');
      expect((diagnostic.relatedInformation ?? []).length).toBeGreaterThan(0);

      // --- only one scan ran for the save ---------------------------------
      await sleep(400);
      expect(harness.published.filter((entry) => normalize(entry.uri) === normalize(uri))).toHaveLength(1);

      // --- gate status ----------------------------------------------------
      const status = (await harness.client.sendRequest('proofgate/gateStatus', {})) as GateStatusPayload;
      expect(status.scanned).toBe(true);
      expect(status.gateStatus).toBe('BLOCK');
      expect(status.counts.block).toBeGreaterThan(0);
      expect(status.durationMs).toBeGreaterThan(0);

      // --- latest findings ------------------------------------------------
      const findings = (await harness.client.sendRequest('proofgate/latestFindings', {})) as Finding[];
      expect(findings.some((finding) => finding.ruleId === 'sqli')).toBe(true);

      // --- code action ----------------------------------------------------
      const actions = (await harness.client.sendRequest('textDocument/codeAction', {
        textDocument: { uri: dbUri },
        range: diagnostic.range,
        context: { diagnostics: [diagnostic] },
      })) as CodeAction[];

      const action = actions.find((entry) => entry.title === 'Propose & Verify Fix');
      expect(action).toBeDefined();
      expect(action!.kind).toBe('quickfix');
      expect(action!.command?.command).toBe('proofgate.verifyFix');
      expect(action!.command?.arguments).toEqual([dbUri, diagnostic.code]);

      // --- verify with the default (disabled) provider: honest SKIPPED ----
      const progress: string[] = [];
      harness.client.onNotification('proofgate/verificationProgress', (payload: { message: string }) => {
        progress.push(payload.message);
      });

      const verified = (await harness.client.sendRequest('proofgate/verifyFix', {
        uri: dbUri,
        findingId: diagnostic.code as string,
      })) as VerifyFixResult;

      expect(verified.status).toBe('SKIPPED');
      expect(verified.workspaceEdit).toBeUndefined();
      expect(verified.message).toContain('Nothing to apply');
      expect(progress.length).toBeGreaterThan(0);
      expect(progress[0]).toContain('provider "disabled"');
    } finally {
      harness.dispose();
    }
  }, 180_000);

  it('re-scans on the Scan Workspace command and reports an unscanned gate before that', async () => {
    const root = makeRepo(vulnerableRepoFiles());
    dirs.push(root);

    const harness = await startHarness(root);
    const uri = URI.file(path.join(root, 'src', 'app.js')).toString();

    try {
      const before = (await harness.client.sendRequest('proofgate/gateStatus', {})) as GateStatusPayload;
      expect(before.scanned).toBe(false);
      expect(before.gateStatus).toBeNull();
      expect(await harness.client.sendRequest('proofgate/latestFindings', {})).toEqual([]);

      const pending = harness.waitForDiagnostics(uri);
      const started = Date.now();
      const status = (await harness.client.sendRequest('proofgate/scanWorkspace', {})) as GateStatusPayload;
      await pending;
      console.log(`[lsp] scanWorkspace -> publishDiagnostics latency: ${Date.now() - started} ms`);

      expect(status.scanned).toBe(true);
      expect(status.gateStatus).toBe('BLOCK');
      expect(status.counts.block).toBeGreaterThan(0);
    } finally {
      harness.dispose();
    }
  }, 180_000);
});
