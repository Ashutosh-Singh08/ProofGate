/**
 * Connection wiring for the ProofGate language server.
 *
 * Everything that can be tested lives in its own module (`debounce`,
 * `single-flight`, `diagnostics`, `analysis-service`, `patch`, `bridge`,
 * `gate-status`); this file only adapts those to an LSP connection.
 *
 * Deliberate design point: the server declares **no** `didChange` sync kind and
 * registers no change handler, so it cannot react to keystrokes. Analysis is
 * triggered by `didSave` only (debounced), plus the explicit Scan Workspace
 * command.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  CodeActionKind,
  TextDocumentSyncKind,
  type CodeAction,
  type CodeActionParams,
  type Connection,
  type Diagnostic,
  type DidSaveTextDocumentParams,
  type InitializeParams,
  type InitializeResult,
} from 'vscode-languageserver';
import { URI } from 'vscode-uri';
import type { Finding, LLMProvider, ScanResult } from '@proofgate/types';
import { runScan } from './analysis-service';
import { runVerification } from './bridge';
import { createDebouncer, type Debouncer } from './debounce';
import { diagnosticsByUri, findingUri } from './diagnostics';
import { gateStatusPayload } from './gate-status';
import {
  DEFAULT_SETTINGS,
  GATE_STATUS_REQUEST,
  LATEST_FINDINGS_REQUEST,
  PROPOSE_AND_VERIFY_FIX_TITLE,
  SCAN_WORKSPACE_REQUEST,
  VERIFICATION_PROGRESS_NOTIFICATION,
  VERIFY_FIX_COMMAND,
  VERIFY_FIX_REQUEST,
  type LspSettings,
  type VerifyFixParams,
  type VerifyFixResult,
} from './protocol';
import { createSingleFlight } from './single-flight';

export interface ServerDeps {
  /** Injected in tests; by default the bridge builds its own provider. */
  createProvider?: (kind: LspSettings['provider']) => LLMProvider;
  now?: () => Date;
}

export interface ServerHandle {
  /** Stop timers and in-flight work (used by shutdown and by tests). */
  dispose(): void;
  /** Current settings — exposed for tests. */
  settings(): LspSettings;
}

const SERVER_NAME = 'proofgate-lsp';
const SERVER_VERSION = '0.1.0';

function resolveRootDir(params: InitializeParams): string | null {
  const folder = params.workspaceFolders?.find((candidate) => candidate.uri.length > 0);
  const uri = folder?.uri ?? params.rootUri ?? null;
  if (uri) {
    try {
      return path.resolve(URI.parse(uri).fsPath);
    } catch {
      /* fall through to rootPath */
    }
  }
  return params.rootPath ? path.resolve(params.rootPath) : null;
}

function readSettings(raw: unknown): Partial<LspSettings> {
  if (!raw || typeof raw !== 'object') return {};
  const source = (raw as { proofgate?: unknown }).proofgate ?? raw;
  if (!source || typeof source !== 'object') return {};
  const value = source as Record<string, unknown>;

  const settings: Partial<LspSettings> = {};
  if (typeof value.debounceMs === 'number' && Number.isFinite(value.debounceMs)) {
    settings.debounceMs = Math.max(0, Math.floor(value.debounceMs));
  }
  if (value.provider === 'disabled' || value.provider === 'ollama' || value.provider === 'gemini') {
    settings.provider = value.provider;
  }
  if (Array.isArray(value.enabledRules)) {
    settings.enabledRules = value.enabledRules.filter((rule): rule is string => typeof rule === 'string');
  }
  if (typeof value.maxFiles === 'number' && Number.isFinite(value.maxFiles)) settings.maxFiles = value.maxFiles;
  if (typeof value.maxDepth === 'number' && Number.isFinite(value.maxDepth)) settings.maxDepth = value.maxDepth;
  return settings;
}

function findingIdOf(diagnostic: Diagnostic): string | null {
  if (typeof diagnostic.code === 'string' && diagnostic.code.length > 0) return diagnostic.code;
  const data = diagnostic.data as { findingId?: unknown } | undefined;
  return typeof data?.findingId === 'string' ? data.findingId : null;
}

export function startServer(connection: Connection, deps: ServerDeps = {}): ServerHandle {
  let settings: LspSettings = { ...DEFAULT_SETTINGS };
  let rootDir: string | null = null;
  let lastScan: ScanResult | null = null;
  let publishedUris = new Set<string>();
  /** Buffers the editor has open; text is the last saved content. */
  const openDocuments = new Map<string, string>();

  const flight = createSingleFlight<ScanResult>();

  const triggerScan = (reason: string): void => {
    void scan(reason);
  };

  let debouncer: Debouncer<[string]> = createDebouncer(settings.debounceMs, (uri) => triggerScan(`didSave ${uri}`));

  function applySettings(raw: unknown): void {
    settings = { ...settings, ...readSettings(raw) };
    debouncer.cancel();
    debouncer = createDebouncer(settings.debounceMs, (uri) => triggerScan(`didSave ${uri}`));
  }

  async function scan(reason: string): Promise<ScanResult | null> {
    if (!rootDir) {
      connection.console.warn(`[proofgate] ignoring ${reason}: no workspace root`);
      return null;
    }

    const outcome = await flight.run((ctx) =>
      runScan({ rootDir: rootDir as string, settings }, ctx, (line) => connection.console.log(`[proofgate] ${line}`)),
    );

    if (outcome.status === 'completed') {
      lastScan = outcome.value;
      publish(outcome.value);
      connection.console.log(
        `[proofgate] ${reason}: ${outcome.value.gateStatus} — ${outcome.value.gateReason} (${outcome.value.durationMs}ms, ` +
          `${outcome.value.findings.length} finding(s) in ${outcome.value.filesRead} file(s))`,
      );
      return outcome.value;
    }

    if (outcome.status === 'superseded') {
      connection.console.log(`[proofgate] ${reason}: superseded by a newer scan; nothing published`);
      return null;
    }

    connection.window.showErrorMessage(`ProofGate scan failed: ${outcome.error.message}`);
    return null;
  }

  function publish(result: ScanResult): void {
    const byUri = diagnosticsByUri(result.findings, result.rootDir);
    const next = new Set(byUri.keys());
    for (const uri of publishedUris) {
      if (!next.has(uri)) void connection.sendDiagnostics({ uri, diagnostics: [] });
    }
    for (const [uri, diagnostics] of byUri) {
      void connection.sendDiagnostics({ uri, diagnostics });
    }
    publishedUris = next;
  }

  function documentTextFor(uri: string): string | null {
    const fromBuffer = openDocuments.get(uri);
    if (fromBuffer !== undefined) return fromBuffer;
    try {
      return fs.readFileSync(URI.parse(uri).fsPath, 'utf8');
    } catch {
      return null;
    }
  }

  connection.onInitialize((params: InitializeParams): InitializeResult => {
    rootDir = resolveRootDir(params);
    applySettings(params.initializationOptions);
    connection.console.log(`[proofgate] initialized for ${rootDir ?? '<no workspace'}`);

    return {
      capabilities: {
        // Open/close and save only: no change notifications are requested, so
        // the server physically cannot analyse on keystrokes.
        textDocumentSync: {
          openClose: true,
          change: TextDocumentSyncKind.None,
          save: { includeText: true },
        },
        codeActionProvider: { codeActionKinds: [CodeActionKind.QuickFix] },
      },
      serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
    };
  });

  connection.onInitialized(() => {
    connection.console.log('[proofgate] client initialized; waiting for saves');
  });

  connection.onDidChangeConfiguration((params) => applySettings(params.settings));

  connection.onDidOpenTextDocument((params) => {
    openDocuments.set(params.textDocument.uri, params.textDocument.text);
  });

  connection.onDidCloseTextDocument((params) => {
    openDocuments.delete(params.textDocument.uri);
  });

  connection.onDidSaveTextDocument((params: DidSaveTextDocumentParams) => {
    if (typeof params.text === 'string') openDocuments.set(params.textDocument.uri, params.text);
    debouncer.schedule(params.textDocument.uri);
  });

  connection.onCodeAction((params: CodeActionParams): CodeAction[] => {
    const findings = lastScan?.findings ?? [];
    const byId = new Map(findings.map((finding) => [finding.id, finding]));
    const actions: CodeAction[] = [];
    const seen = new Set<string>();

    const offer = (finding: Finding, diagnostic: Diagnostic | undefined): void => {
      if (finding.gateAction !== 'BLOCK' || seen.has(finding.id)) return;
      seen.add(finding.id);
      actions.push({
        title: PROPOSE_AND_VERIFY_FIX_TITLE,
        kind: CodeActionKind.QuickFix,
        ...(diagnostic ? { diagnostics: [diagnostic] } : {}),
        command: {
          title: PROPOSE_AND_VERIFY_FIX_TITLE,
          command: VERIFY_FIX_COMMAND,
          arguments: [params.textDocument.uri, finding.id],
        },
      });
    };

    for (const diagnostic of params.context.diagnostics) {
      const id = findingIdOf(diagnostic);
      const finding = id ? byId.get(id) : undefined;
      if (finding) offer(finding, diagnostic);
    }

    // No diagnostics in context (cursor invocation): offer the blocking
    // findings that start inside the requested range.
    if (actions.length === 0) {
      for (const finding of findings) {
        if (finding.gateAction !== 'BLOCK') continue;
        const line = finding.startLine - 1;
        if (line >= params.range.start.line && line <= params.range.end.line) offer(finding, undefined);
      }
    }

    return actions;
  });

  connection.onRequest(GATE_STATUS_REQUEST, () => gateStatusPayload(lastScan));

  connection.onRequest(LATEST_FINDINGS_REQUEST, (): Finding[] => lastScan?.findings ?? []);

  connection.onRequest(SCAN_WORKSPACE_REQUEST, async () => {
    await scan('scanWorkspace command');
    return gateStatusPayload(lastScan);
  });

  connection.onRequest(VERIFY_FIX_REQUEST, async (params: VerifyFixParams): Promise<VerifyFixResult> => {
    const finding = lastScan?.findings.find((candidate) => candidate.id === params.findingId);
    if (!finding || !rootDir) {
      const summary = `Unknown finding ${params.findingId}; run a scan first.`;
      return {
        status: 'ERROR',
        summary,
        patchDiff: '',
        exploitTestSource: '',
        logs: [],
        message: `Nothing to apply. ${summary}`,
      };
    }

    const documentUri = params.uri && params.uri.length > 0 ? params.uri : findingUri(rootDir, finding.filePath);
    const documentText = documentTextFor(documentUri) ?? '';

    return runVerification({
      rootDir,
      finding,
      documentUri,
      documentText,
      ...(deps.createProvider ? { provider: deps.createProvider(settings.provider) } : { providerKind: settings.provider }),
      onProgress: (payload) => connection.sendNotification(VERIFICATION_PROGRESS_NOTIFICATION, payload),
      ...(deps.now ? { now: deps.now } : {}),
    });
  });

  const dispose = (): void => {
    debouncer.cancel();
    flight.cancel();
  };

  connection.onShutdown(() => {
    dispose();
  });

  return {
    dispose,
    settings: () => ({ ...settings }),
  };
}
