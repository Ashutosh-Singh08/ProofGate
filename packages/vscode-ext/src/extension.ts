/**
 * ProofGate VS Code / Cursor extension entry point.
 *
 * NOT unit-testable here: it imports `vscode` and needs an editor host. Every
 * decision that does not need the editor lives in `status-bar.ts`,
 * `attack-path-model.ts`, `watchdog.ts` and `server-path.ts`, which are tested.
 *
 * The server is spawned over stdio from `packages/lsp/dist/bin.js`; see
 * `server-path.ts` for the resolution order and the packaged-build layout.
 */

import fs from 'node:fs';
import path from 'node:path';
import * as vscode from 'vscode';
import { LanguageClient, State, TransportKind, type LanguageClientOptions, type ServerOptions } from 'vscode-languageclient/node';
import { AttackPathTreeProvider } from './attack-path-view';
import {
  GATE_STATUS_REQUEST,
  LATEST_FINDINGS_REQUEST,
  SCAN_WORKSPACE_REQUEST,
  VERIFICATION_PROGRESS_NOTIFICATION,
  VERIFY_FIX_REQUEST,
  type FindingDto,
  type GateStatusPayload,
  type ProofGateSettings,
  type RawWorkspaceEdit,
  type VerificationProgressPayload,
  type VerifyFixResult,
} from './protocol';
import { resolveServer } from './server-path';
import { statusBarModel, type ClientState } from './status-bar';
import { createCrashWatchdog } from './watchdog';

const MAX_RESTARTS = 3;
const RESTART_WINDOW_MS = 60_000;
const ATTACK_PATH_VIEW_ID = 'proofgate.attackPath';

function readSettings(): ProofGateSettings {
  const config = vscode.workspace.getConfiguration('proofgate');
  return {
    debounceMs: config.get<number>('debounceMs', 300),
    provider: config.get<ProofGateSettings['provider']>('provider', 'disabled'),
    enabledRules: config.get<string[]>('enabledRules', []),
  };
}

function workspaceRoot(): string | null {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? null;
}

function toVscodeEdit(raw: RawWorkspaceEdit): vscode.WorkspaceEdit {
  const edit = new vscode.WorkspaceEdit();
  for (const [uri, edits] of Object.entries(raw.changes ?? {})) {
    edit.set(
      vscode.Uri.parse(uri),
      edits.map(
        (entry) =>
          new vscode.TextEdit(
            new vscode.Range(
              entry.range.start.line,
              entry.range.start.character,
              entry.range.end.line,
              entry.range.end.character,
            ),
            entry.newText,
          ),
      ),
    );
  }
  return edit;
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const output = vscode.window.createOutputChannel('ProofGate');
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  status.command = 'proofgate.showAttackPath';
  status.show();

  const tree = new AttackPathTreeProvider((filePath) => {
    const root = workspaceRoot();
    return root ? vscode.Uri.file(path.join(root, ...filePath.split('/'))) : vscode.Uri.file(filePath);
  });

  context.subscriptions.push(output, status, tree, vscode.window.registerTreeDataProvider(ATTACK_PATH_VIEW_ID, tree));

  const watchdog = createCrashWatchdog({ maxRestarts: MAX_RESTARTS, windowMs: RESTART_WINDOW_MS });

  let client: LanguageClient | null = null;
  let state: ClientState = 'starting';
  let gate: GateStatusPayload | null = null;
  let intentionalStop = false;

  const render = (): void => {
    const model = statusBarModel({ state, gate, restarts: watchdog.crashes, maxRestarts: MAX_RESTARTS });
    status.text = model.text;
    status.tooltip = model.tooltip;
    status.backgroundColor =
      model.severity === 'error'
        ? new vscode.ThemeColor('statusBarItem.errorBackground')
        : model.severity === 'warning'
          ? new vscode.ThemeColor('statusBarItem.warningBackground')
          : undefined;
  };

  const refreshFindings = async (): Promise<void> => {
    if (!client || state !== 'running') return;
    try {
      tree.setFindings(await client.sendRequest<FindingDto[]>(LATEST_FINDINGS_REQUEST, {}));
    } catch (error) {
      output.appendLine(`could not read the latest findings: ${(error as Error).message}`);
    }
  };

  const refreshGate = async (): Promise<void> => {
    if (!client || state !== 'running') return;
    try {
      gate = await client.sendRequest<GateStatusPayload>(GATE_STATUS_REQUEST, {});
      render();
      await refreshFindings();
    } catch (error) {
      output.appendLine(`could not read the gate status: ${(error as Error).message}`);
    }
  };

  const startClient = async (): Promise<void> => {
    const resolved = resolveServer({
      extensionPath: context.extensionPath,
      env: process.env,
      exists: (candidate) => fs.existsSync(candidate),
    });

    if (!resolved.ok) {
      state = 'crashed';
      output.appendLine(resolved.message);
      void vscode.window.showErrorMessage(resolved.message);
      render();
      return;
    }

    output.appendLine(`starting the language server from ${resolved.server.path} (${resolved.server.source})`);

    const serverOptions: ServerOptions = {
      command: resolved.server.command,
      args: resolved.server.args,
      transport: TransportKind.stdio,
      options: { cwd: path.dirname(resolved.server.path) },
    };

    const clientOptions: LanguageClientOptions = {
      documentSelector: [
        { scheme: 'file', language: 'javascript' },
        { scheme: 'file', language: 'typescript' },
        { scheme: 'file', language: 'javascriptreact' },
        { scheme: 'file', language: 'typescriptreact' },
      ],
      outputChannel: output,
      initializationOptions: { proofgate: readSettings() },
      // Every published diagnostic means the gate may have changed.
      middleware: {
        handleDiagnostics: (uri, diagnostics, next) => {
          next(uri, diagnostics);
          void refreshGate();
        },
      },
    };

    const next = new LanguageClient('proofgate', 'ProofGate', serverOptions, clientOptions);

    next.onDidChangeState((event) => {
      if (event.newState === State.Running) {
        state = 'running';
        watchdog.reset();
        render();
        void refreshGate();
        return;
      }
      if (event.newState === State.Stopped) {
        if (intentionalStop) {
          state = 'stopped';
          render();
          return;
        }
        const decision = watchdog.onCrash();
        output.appendLine(`the language server stopped unexpectedly: ${decision.reason}`);
        if (decision.restart) {
          state = 'starting';
          render();
          setTimeout(() => void startClient(), decision.delayMs);
        } else {
          state = 'crashed';
          render();
          void vscode.window.showErrorMessage(
            `ProofGate language server keeps crashing (${decision.reason}). Restart it manually.`,
          );
        }
      }
    });

    next.onNotification(VERIFICATION_PROGRESS_NOTIFICATION, (payload: VerificationProgressPayload) => {
      output.appendLine(`[verify ${payload.findingId}] ${payload.message}`);
      status.text = 'ProofGate: verifying…';
    });

    client = next;
    try {
      await next.start();
    } catch (error) {
      output.appendLine(`the language server failed to start: ${(error as Error).message}`);
      state = 'crashed';
      render();
      void vscode.window.showErrorMessage(`ProofGate language server failed to start: ${(error as Error).message}`);
    }
  };

  context.subscriptions.push(
    vscode.commands.registerCommand('proofgate.scanWorkspace', async () => {
      if (!client || state !== 'running') {
        void vscode.window.showWarningMessage('ProofGate is not running; start it with "ProofGate: Restart Server".');
        return;
      }
      const result = await client.sendRequest<GateStatusPayload>(SCAN_WORKSPACE_REQUEST, {});
      gate = result;
      render();
      await refreshFindings();
      void vscode.window.showInformationMessage(`ProofGate: ${result.gateStatus} — ${result.gateReason}`);
    }),

    vscode.commands.registerCommand('proofgate.verifyFix', async (uri: string, findingId: string) => {
      if (!client || state !== 'running') {
        void vscode.window.showWarningMessage('ProofGate is not running; start it with "ProofGate: Restart Server".');
        return;
      }

      output.show(true);
      output.appendLine(`verifying a fix for ${findingId}…`);
      const result = await client.sendRequest<VerifyFixResult>(VERIFY_FIX_REQUEST, { uri, findingId });
      output.appendLine(`status: ${result.status}`);
      output.appendLine(result.summary);
      for (const log of result.logs) {
        output.appendLine(`  [${log.step}] ${log.ok ? 'ok' : 'failed'} (${log.durationMs}ms) ${log.output}`);
      }

      if (result.workspaceEdit) {
        const applied = await vscode.workspace.applyEdit(toVscodeEdit(result.workspaceEdit));
        if (applied) {
          void vscode.window.showInformationMessage(result.message);
          await refreshGate();
          return;
        }
        void vscode.window.showErrorMessage('ProofGate produced a verified patch but VS Code refused to apply it.');
        return;
      }

      // Nothing was verified: say so instead of pretending a fix exists.
      void vscode.window.showWarningMessage(result.message);
      render();
    }),

    vscode.commands.registerCommand('proofgate.showAttackPath', async () => {
      await refreshFindings();
      await vscode.commands.executeCommand(`${ATTACK_PATH_VIEW_ID}.focus`);
    }),

    vscode.commands.registerCommand('proofgate.restartServer', async () => {
      intentionalStop = true;
      watchdog.reset();
      try {
        await client?.stop();
      } finally {
        intentionalStop = false;
      }
      state = 'starting';
      gate = null;
      render();
      await startClient();
    }),

    vscode.workspace.onDidChangeConfiguration(async (event) => {
      if (!event.affectsConfiguration('proofgate') || !client) return;
      await client.sendNotification('workspace/didChangeConfiguration', { settings: { proofgate: readSettings() } });
    }),
  );

  render();
  await startClient();
}

export async function deactivate(): Promise<void> {
  // The client is stopped by the subscriptions registered in `activate`; the
  // language server exits when its stdio stream closes.
  return Promise.resolve();
}
