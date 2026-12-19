import { describe, expect, it } from 'vitest';
import type { TextEdit } from 'vscode-languageserver';
import {
  applyPatchToText,
  applyTextEdits,
  parseUnifiedDiff,
  patchToTextEdits,
  selectFilePatch,
} from '../src/patch';

const ORIGINAL = ['const a = 1;', 'const b = 2;', 'const c = 3;', ''].join('\n');

function diffFor(path: string, body: string): string {
  return [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, body].join('\n');
}

describe('parseUnifiedDiff', () => {
  it('parses a git diff into file patches and hunks', () => {
    const patches = parseUnifiedDiff(
      diffFor('src/app.js', ['@@ -1,2 +1,2 @@', ' const a = 1;', '-const b = 2;', '+const b = 20;', ''].join('\n')),
    );

    expect(patches).toHaveLength(1);
    expect(patches[0]!.newPath).toBe('src/app.js');
    expect(patches[0]!.hunks).toHaveLength(1);
    expect(patches[0]!.hunks[0]).toMatchObject({ oldStart: 1, oldLines: 2, newStart: 1, newLines: 2 });
    expect(patches[0]!.hunks[0]!.lines.map((line) => `${line.kind}${line.text}`)).toEqual([
      ' const a = 1;',
      '-const b = 2;',
      '+const b = 20;',
    ]);
  });

  it('supports a bare unified diff without the git header', () => {
    const patches = parseUnifiedDiff(['--- a/src/db.js', '+++ b/src/db.js', '@@ -1 +1 @@', '-old', '+new', ''].join('\n'));
    expect(selectFilePatch(patches, 'src/db.js')).not.toBeNull();
  });
});

describe('patchToTextEdits', () => {
  it('turns a hunk into an edit that reproduces the patched text', () => {
    const patch = parseUnifiedDiff(
      diffFor('src/app.js', ['@@ -1,2 +1,2 @@', ' const a = 1;', '-const b = 2;', '+const b = 20;', ''].join('\n')),
    )[0]!;

    const edits = patchToTextEdits(ORIGINAL, patch);
    expect(edits).not.toBeNull();
    expect(applyTextEdits(ORIGINAL, edits!)).toBe(ORIGINAL.replace('const b = 2;', 'const b = 20;'));
  });

  it('matches the line-based reference implementation on multi-hunk patches', () => {
    const patch = parseUnifiedDiff(
      diffFor(
        'src/app.js',
        [
          '@@ -1,1 +1,2 @@',
          ' const a = 1;',
          '+const inserted = true;',
          '@@ -3,1 +4,1 @@',
          '-const c = 3;',
          '+const c = 30;',
          '',
        ].join('\n'),
      ),
    )[0]!;

    const expected = applyPatchToText(ORIGINAL, patch);
    expect(expected).toBe(['const a = 1;', 'const inserted = true;', 'const b = 2;', 'const c = 30;', ''].join('\n'));

    const edits = patchToTextEdits(ORIGINAL, patch);
    expect(edits).toHaveLength(2);
    expect(applyTextEdits(ORIGINAL, edits!)).toBe(expected);
  });

  it('handles a pure insertion after the last line', () => {
    const original = ['const a = 1;'].join('\n');
    const patch = parseUnifiedDiff(diffFor('src/app.js', ['@@ -1,0 +2,1 @@', '+const b = 2;', ''].join('\n')))[0]!;

    const edits = patchToTextEdits(original, patch);
    expect(edits).not.toBeNull();
    expect(applyTextEdits(original, edits!)).toBe('const a = 1;\nconst b = 2;');
  });

  it('preserves CRLF line endings', () => {
    const original = ['const a = 1;', 'const b = 2;', ''].join('\r\n');
    const patch = parseUnifiedDiff(diffFor('src/app.js', ['@@ -1,2 +1,2 @@', ' const a = 1;', '-const b = 2;', '+const b = 20;', ''].join('\n')))[0]!;

    const edits = patchToTextEdits(original, patch);
    expect(edits).not.toBeNull();
    expect(applyTextEdits(original, edits!)).toBe(['const a = 1;', 'const b = 20;', ''].join('\r\n'));
  });

  it('returns null when the buffer no longer matches the patch context', () => {
    const patch = parseUnifiedDiff(
      diffFor('src/app.js', ['@@ -1,2 +1,2 @@', ' const a = 1;', '-const b = 2;', '+const b = 20;', ''].join('\n')),
    )[0]!;

    const stale = ['const a = 1;', 'const b = 999;', ''].join('\n');
    expect(patchToTextEdits(stale, patch)).toBeNull();
    expect(applyPatchToText(stale, patch)).toBeNull();
  });

  it('refuses patches with a no-newline marker instead of guessing', () => {
    const patch = parseUnifiedDiff(
      diffFor('src/app.js', ['@@ -1,1 +1,1 @@', '-const a = 1;', '\\ No newline at end of file', '+const a = 2;', ''].join('\n')),
    )[0]!;

    expect(patchToTextEdits('const a = 1;', patch)).toBeNull();
  });
});

describe('applyTextEdits', () => {
  it('rejects overlapping edits', () => {
    const edits: TextEdit[] = [
      { range: { start: { line: 0, character: 0 }, end: { line: 1, character: 0 } }, newText: 'x' },
      { range: { start: { line: 0, character: 5 }, end: { line: 1, character: 5 } }, newText: 'y' },
    ];
    expect(() => applyTextEdits(ORIGINAL, edits)).toThrow(/overlapping/);
  });
});
