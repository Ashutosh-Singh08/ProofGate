/**
 * Propose & Verify Fix bridge.
 *
 * Runs `@proofgate/verifier`'s `FAIL -> PATCH -> PASS` loop for one finding and
 * turns the outcome into an LSP payload. The only way a `WorkspaceEdit` is ever
 * produced is a `VERIFIED` / `TYPE_AND_RESCAN_VERIFIED` result whose patch
 * applies cleanly to the buffer; everything else returns nothing to apply and
 * an honest message.
 *
 * Nothing here is mocked: with the default `DisabledProvider` the verifier
 * reports `SKIPPED` because no patch exists to prove anything.
 */

import fs from 'node:fs';
import path from 'node:path';
import type { TextEdit, WorkspaceEdit } from 'vscode-languageserver';
import { URI } from 'vscode-uri';
import type {
  Finding,
  LLMProvider,
  SandboxRunner,
  VerificationStatus,
  VerificationStepLog,
} from '@proofgate/types';
import { WorktreeSandbox, buildAstSlice, createProvider, verifyFinding } from '@proofgate/verifier';
import { patchToTextEdits, parseUnifiedDiff } from './patch';
import type { VerificationProgressPayload } from './protocol';

export const APPLYABLE_STATUSES: ReadonlySet<VerificationStatus> = new Set<VerificationStatus>([
  'VERIFIED',
  'TYPE_AND_RESCAN_VERIFIED',
]);

export interface VerifyBridgeOptions {
  rootDir: string;
  finding: Finding;
  /** URI of the buffer the edit would be applied to. */
  documentUri: string;
  /** Current text of that buffer (saved file, or the editor buffer). */
  documentText: string;
  /** Injected for tests; defaults to `createProvider(kind)`. */
  provider?: LLMProvider;
  providerKind?: 'disabled' | 'ollama' | 'gemini';
  /** Injected for tests; defaults to a real `WorktreeSandbox` over `rootDir`. */
  sandbox?: SandboxRunner;
  /** Text of any other file the patch touches; defaults to reading from disk. */
  resolveText?: (filePath: string) => string | null;
  onProgress?: (payload: VerificationProgressPayload) => void;
  linkNodeModules?: boolean;
  timeoutMs?: number;
  maxRetries?: number;
  now?: () => Date;
}

export interface VerifyBridgeResult {
  status: VerificationStatus;
  summary: string;
  patchDiff: string;
  exploitTestSource: string;
  logs: VerificationStepLog[];
  message: string;
  workspaceEdit?: WorkspaceEdit;
}

function readFileText(rootDir: string, filePath: string): string | null {
  try {
    return fs.readFileSync(path.join(path.resolve(rootDir), ...filePath.split('/')), 'utf8');
  } catch {
    return null;
  }
}

/** Build the edits for every file the patch touches, or an explanation. */
export function buildWorkspaceEdit(options: {
  rootDir: string;
  documentUri: string;
  documentText: string;
  patchDiff: string;
  primaryFilePath: string;
  resolveText?: (filePath: string) => string | null;
}): { edit?: WorkspaceEdit; reason?: string; files: string[] } {
  const patches = parseUnifiedDiff(options.patchDiff);
  if (patches.length === 0) return { reason: 'the verified patch contains no hunks', files: [] };

  const changes: Record<string, TextEdit[]> = {};
  const files: string[] = [];

  for (const patch of patches) {
    const filePath = patch.newPath === '/dev/null' ? patch.oldPath : patch.newPath;
    if (patch.newPath === '/dev/null' || patch.oldPath === '/dev/null') {
      return { reason: `the patch creates or deletes ${filePath}; applying it needs a file operation, not an edit`, files };
    }

    const isPrimary = filePath === options.primaryFilePath;
    const text = isPrimary ? options.documentText : (options.resolveText?.(filePath) ?? readFileText(options.rootDir, filePath));
    if (text === null) return { reason: `could not read ${filePath} to apply the patch`, files };

    const edits = patchToTextEdits(text, patch);
    if (edits === null) {
      return { reason: `the verified patch does not apply to the current contents of ${filePath}`, files };
    }

    const uri = isPrimary ? options.documentUri : URI.file(path.join(path.resolve(options.rootDir), ...filePath.split('/'))).toString();
    changes[uri] = edits;
    files.push(filePath);
  }

  return { edit: { changes }, files };
}

/** Run verification for one finding and translate the result for the client. */
export async function runVerification(options: VerifyBridgeOptions): Promise<VerifyBridgeResult> {
  const now = options.now ?? ((): Date => new Date());
  const progress = (message: string): void => {
    options.onProgress?.({ findingId: options.finding.id, message, at: now().toISOString() });
  };

  let provider: LLMProvider;
  if (options.provider) {
    provider = options.provider;
  } else {
    try {
      provider = createProvider(options.providerKind);
    } catch (error) {
      const summary = `No LLM provider could be created: ${(error as Error).message}`;
      return {
        status: 'ERROR',
        summary,
        patchDiff: '',
        exploitTestSource: '',
        logs: [],
        message: `Nothing to apply. ${summary}`,
      };
    }
  }

  const slice = buildAstSlice(options.rootDir, options.finding);
  progress(`sliced ${slice.filePath}:${slice.startLine}-${slice.endLine} with provider "${provider.name}"`);

  const sandbox = options.sandbox ?? new WorktreeSandbox({ rootDir: options.rootDir, timeoutMs: options.timeoutMs });

  const result = await verifyFinding({
    rootDir: options.rootDir,
    finding: options.finding,
    provider,
    sandbox,
    onProgress: progress,
    ...(options.linkNodeModules === undefined ? {} : { linkNodeModules: options.linkNodeModules }),
    ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
    ...(options.maxRetries === undefined ? {} : { maxRetries: options.maxRetries }),
  });

  const base: VerifyBridgeResult = {
    status: result.status,
    summary: result.summary,
    patchDiff: result.patchDiff,
    exploitTestSource: result.exploitTestSource,
    logs: result.logs,
    message: result.summary,
  };

  if (!APPLYABLE_STATUSES.has(result.status)) {
    return { ...base, message: `Nothing to apply (${result.status}). ${result.summary}` };
  }

  if (result.patchDiff.trim().length === 0) {
    return { ...base, message: `Nothing to apply: the run reported ${result.status} but produced no patch. ${result.summary}` };
  }

  const built = buildWorkspaceEdit({
    rootDir: options.rootDir,
    documentUri: options.documentUri,
    documentText: options.documentText,
    patchDiff: result.patchDiff,
    primaryFilePath: options.finding.filePath,
    ...(options.resolveText ? { resolveText: options.resolveText } : {}),
  });

  if (!built.edit) {
    return {
      ...base,
      message: `Verified in the sandbox, but nothing was applied: ${built.reason}. ${result.summary}`,
    };
  }

  return {
    ...base,
    workspaceEdit: built.edit,
    message:
      `Applied the ${result.status} patch to ${built.files.join(', ')} after ${result.attempts} attempt(s). ` +
      `${result.summary}` +
      (built.files.includes(options.finding.filePath)
        ? ''
        : ` Note: the verified patch does not modify ${options.finding.filePath}, the file the finding is anchored to.`),
  };
}
