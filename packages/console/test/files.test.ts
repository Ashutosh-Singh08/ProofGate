import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FilesError, listFiles, readFileForView, FILE_VIEW_MAX_BYTES } from '../src/files';

let root: string;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-files-unit-'));
  fs.mkdirSync(path.join(root, 'src'), { recursive: true });
  fs.mkdirSync(path.join(root, 'node_modules', 'left-pad'), { recursive: true });
  fs.mkdirSync(path.join(root, '.git'), { recursive: true });
  fs.mkdirSync(path.join(root, 'dist'), { recursive: true });
  fs.mkdirSync(path.join(root, '.github'), { recursive: true });
  fs.mkdirSync(path.join(root, 'a', 'b', 'c'), { recursive: true });

  fs.writeFileSync(path.join(root, 'src', 'app.js'), 'const a = 1;\nconst b = 2;\n');
  fs.writeFileSync(path.join(root, 'README.md'), '# demo\n');
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=abc\n');
  fs.writeFileSync(path.join(root, '.github', 'ci.yml'), 'name: ci\n');
  fs.writeFileSync(path.join(root, 'node_modules', 'left-pad', 'index.js'), 'module.exports = 1;');
  fs.writeFileSync(path.join(root, '.git', 'config'), '[core]');
  fs.writeFileSync(path.join(root, 'dist', 'out.js'), 'compiled');
  fs.writeFileSync(path.join(root, 'a', 'b', 'c', 'deep.txt'), 'deep');
  fs.writeFileSync(path.join(root, 'binary.bin'), Buffer.from([65, 0, 66]));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('listFiles', () => {
  it('lists every file with POSIX paths, sorted, without the noise directories', () => {
    const result = listFiles(root);

    expect(result.root).toBe(path.resolve(root));
    expect(result.truncated).toBe(false);
    expect(result.files.map((file) => file.path)).toEqual([
      '.env',
      '.github/ci.yml',
      'README.md',
      'a/b/c/deep.txt',
      'binary.bin',
      'src/app.js',
    ]);
    expect(result.files.find((file) => file.path === 'src/app.js')?.size).toBe('const a = 1;\nconst b = 2;\n'.length);
  });

  it('stops at the entry cap and says so', () => {
    const result = listFiles(root, { maxEntries: 2 });
    expect(result.files.length).toBe(2);
    expect(result.truncated).toBe(true);
  });

  it('stops at the depth cap', () => {
    const result = listFiles(root, { maxDepth: 1 });
    expect(result.files.map((file) => file.path)).not.toContain('a/b/c/deep.txt');
    expect(result.files.map((file) => file.path)).toContain('src/app.js');
  });

  it('refuses a missing path and a file', () => {
    expect(() => listFiles(path.join(root, 'nope'))).toThrow(FilesError);
    expect(() => listFiles(path.join(root, 'README.md'))).toThrow(/not a directory/);
  });
});

describe('readFileForView', () => {
  it('returns the text of a file, its line count and its path relative to the root', () => {
    const view = readFileForView(path.join(root, 'src', 'app.js'), root);

    expect(view.relative).toBe('src/app.js');
    expect(view.binary).toBe(false);
    expect(view.truncated).toBe(false);
    expect(view.content).toBe('const a = 1;\nconst b = 2;\n');
    expect(view.lines).toBe(3);
    expect(view.size).toBeGreaterThan(0);
  });

  it('reports a binary file instead of trying to render it', () => {
    const view = readFileForView(path.join(root, 'binary.bin'), root);
    expect(view.binary).toBe(true);
    expect(view.content).toBe('');
  });

  it('does not read a file that is too large', () => {
    const big = path.join(root, 'big.txt');
    fs.writeFileSync(big, 'x'.repeat(FILE_VIEW_MAX_BYTES + 1));

    const view = readFileForView(big, root);
    expect(view.truncated).toBe(true);
    expect(view.content).toBe('');
    expect(view.size).toBeGreaterThan(FILE_VIEW_MAX_BYTES);
  });

  it('refuses a file outside the root, a directory and a missing file', () => {
    const outside = path.join(path.dirname(root), 'outside.txt');
    fs.writeFileSync(outside, 'secret');

    expect(() => readFileForView(outside, root)).toThrow(/outside the scanned repository/);
    expect(() => readFileForView(path.join(root, 'src'), root)).toThrow(/not a file/);
    expect(() => readFileForView(path.join(root, 'nope.txt'), root)).toThrow(/not found/);

    fs.rmSync(outside, { force: true });
  });

  it('works without a root, and leaves relative empty for an absolute path', () => {
    const view = readFileForView(path.join(root, 'README.md'));
    expect(view.relative).toBeNull();
    expect(view.content).toBe('# demo\n');
  });
});
