import fs from 'node:fs';
import path from 'node:path';
import { URI } from 'vscode-uri';
import type { Finding } from '@proofgate/types';
import { DisabledProvider } from '@proofgate/verifier';
import { afterEach, describe, expect, it } from 'vitest';
import { runScan } from '../src/analysis-service';
import { buildWorkspaceEdit, runVerification } from '../src/bridge';
import { applyTextEdits } from '../src/patch';
import type { VerificationProgressPayload } from '../src/protocol';
import {
  diffOf,
  EXPLOIT_TEST,
  FIXED_APP,
  git,
  goodProposal,
  makeRepo,
  mockProvider,
  removeRepo,
  VACUOUS_EXPLOIT_TEST,
  VULNERABLE_APP,
  vulnerableRepoFiles,
} from './helpers';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

function repo(): string {
  const dir = makeRepo(vulnerableRepoFiles());
  dirs.push(dir);
  return dir;
}

function sqliFinding(root: string): Finding {
  const finding = runScan({ rootDir: root }).findings.find((candidate) => candidate.ruleId === 'sqli');
  if (!finding) throw new Error('fixture produced no sqli finding');
  return finding;
}

function appUri(root: string): string {
  return URI.file(path.join(root, 'src', 'app.js')).toString();
}

function expectCleanRoot(root: string): void {
  expect(git(root, ['status', '--porcelain']).trim()).toBe('');
  expect(git(root, ['worktree', 'list']).split('\n').filter(Boolean)).toHaveLength(1);
}

describe('runVerification', () => {
  it('returns a WorkspaceEdit when the patch is VERIFIED', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const diff = diffOf(root, 'src/app.js', FIXED_APP);
    const { provider, calls } = mockProvider(goodProposal(diff));
    const documentText = fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8');
    const progress: VerificationProgressPayload[] = [];

    const result = await runVerification({
      rootDir: root,
      finding,
      documentUri: appUri(root),
      documentText,
      provider,
      linkNodeModules: false,
      timeoutMs: 60_000,
      onProgress: (payload) => progress.push(payload),
    });

    expect(result.status).toBe('VERIFIED');
    expect(calls()).toBe(1);
    expect(result.patchDiff).toContain('src/app.js');
    expect(result.exploitTestSource).toBe(EXPLOIT_TEST);
    expect(result.logs.some((entry) => entry.step === 'exploit-before' && entry.ok)).toBe(true);
    expect(result.logs.some((entry) => entry.step === 'exploit-after' && entry.ok)).toBe(true);

    const edit = result.workspaceEdit;
    expect(edit).toBeDefined();
    expect(result.message).toContain('src/app.js');
    const changes = edit!.changes!;
    const edits = changes[appUri(root)]!;
    expect(edits.length).toBeGreaterThan(0);
    expect(applyTextEdits(documentText, edits)).toBe(FIXED_APP);

    expect(progress.length).toBeGreaterThan(0);
    expect(progress[0]!.findingId).toBe(finding.id);
    expect(progress.some((entry) => entry.message.includes('baseline rescan'))).toBe(true);

    expectCleanRoot(root);
  }, 180_000);

  it('returns no WorkspaceEdit when the fix could not be proven', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const diff = diffOf(root, 'src/app.js', FIXED_APP);
    // The exploit test passes on the unpatched code: nothing was proven.
    const { provider } = mockProvider(goodProposal(diff, VACUOUS_EXPLOIT_TEST));

    const result = await runVerification({
      rootDir: root,
      finding,
      documentUri: appUri(root),
      documentText: fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8'),
      provider,
      linkNodeModules: false,
      timeoutMs: 60_000,
    });

    expect(result.status).toBe('FAILED_TO_REPRODUCE');
    expect(result.workspaceEdit).toBeUndefined();
    expect(result.message).toContain('Nothing to apply');
    expect(result.message).toContain('FAILED_TO_REPRODUCE');
    expectCleanRoot(root);
  }, 180_000);

  it('reports SKIPPED honestly with the default disabled provider', async () => {
    const root = repo();
    const finding = sqliFinding(root);

    const result = await runVerification({
      rootDir: root,
      finding,
      documentUri: appUri(root),
      documentText: fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8'),
      provider: new DisabledProvider(),
      linkNodeModules: false,
      timeoutMs: 60_000,
    });

    expect(result.status).toBe('SKIPPED');
    expect(result.workspaceEdit).toBeUndefined();
    expect(result.patchDiff).toBe('');
    expect(result.message).toContain('Nothing to apply');
    expect(result.summary).toContain('No patch was synthesised');
    expectCleanRoot(root);
  }, 180_000);
});

describe('buildWorkspaceEdit', () => {
  // `buildWorkspaceEdit` resolves `rootDir` against the working directory and
  // turns the result into a file URI, so the fixture root has to be absolute on
  // every platform (a Windows drive letter is not absolute on Linux).
  const root = path.join(path.parse(process.cwd()).root, 'fixtures', 'repo');

  it('refuses to apply a patch that does not match the buffer', () => {
    const scratch = repo();
    const diff = diffOf(scratch, 'src/app.js', FIXED_APP);

    const built = buildWorkspaceEdit({
      rootDir: root,
      documentUri: 'file:///buffer.js',
      documentText: VULNERABLE_APP.replace(
        "  const sql = 'SELECT * FROM users WHERE id = ' + req.query.id;",
        '  const sql = "edited since the scan";',
      ),
      patchDiff: diff,
      primaryFilePath: 'src/app.js',
    });

    expect(built.edit).toBeUndefined();
    expect(built.reason).toContain('does not apply');
  });

  it('edits every file the patch touches, not just the primary buffer', () => {
    const built = buildWorkspaceEdit({
      rootDir: root,
      documentUri: 'file:///buffer.js',
      documentText: VULNERABLE_APP,
      patchDiff: ['diff --git a/src/other.js b/src/other.js', '--- a/src/other.js', '+++ b/src/other.js', '@@ -1 +1 @@', '-a', '+b', ''].join('\n'),
      primaryFilePath: 'src/app.js',
      resolveText: () => 'a\n',
    });

    expect(built.reason).toBeUndefined();
    expect(built.files).toEqual(['src/other.js']);
    const uri = URI.file(path.join(root, 'src', 'other.js')).toString();
    expect(applyTextEdits('a\n', built.edit!.changes![uri]!)).toBe('b\n');
  });

  it('refuses a patch it cannot read the target of', () => {
    const built = buildWorkspaceEdit({
      rootDir: root,
      documentUri: 'file:///buffer.js',
      documentText: VULNERABLE_APP,
      patchDiff: ['diff --git a/src/other.js b/src/other.js', '--- a/src/other.js', '+++ b/src/other.js', '@@ -1 +1 @@', '-a', '+b', ''].join('\n'),
      primaryFilePath: 'src/app.js',
      resolveText: () => null,
    });

    expect(built.edit).toBeUndefined();
    expect(built.reason).toContain('could not read src/other.js');
  });

  it('refuses a patch with no hunks', () => {
    const built = buildWorkspaceEdit({
      rootDir: root,
      documentUri: 'file:///buffer.js',
      documentText: VULNERABLE_APP,
      patchDiff: '',
      primaryFilePath: 'src/app.js',
    });

    expect(built.edit).toBeUndefined();
    expect(built.reason).toContain('no hunks');
  });
});
