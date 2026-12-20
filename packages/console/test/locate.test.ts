import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { locate, LOCATE_MAX_DEPTH, searchRoots, validateLocateRequest, type LocateFile } from '../src/locate';

const head = (content: string): string => Buffer.from(content, 'utf8').subarray(0, 1024).toString('hex');

let workspace: string;

beforeAll(() => {
  workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-locate-unit-'));
  fs.mkdirSync(path.join(workspace, 'a', 'proj', 'src'), { recursive: true });
  fs.writeFileSync(path.join(workspace, 'a', 'proj', 'src', 'index.js'), 'const one = 1;');
  fs.writeFileSync(path.join(workspace, 'a', 'proj', 'package.json'), '{"name":"proj"}');
  fs.mkdirSync(path.join(workspace, 'b', 'proj', 'src'), { recursive: true });
  fs.writeFileSync(path.join(workspace, 'b', 'proj', 'src', 'index.js'), 'const two = 2;');
});

afterAll(() => {
  fs.rmSync(workspace, { recursive: true, force: true });
});

const roots = (): { extraRoots: string[]; restrictToRoots: boolean } => ({ extraRoots: [workspace], restrictToRoots: true });

describe('locate', () => {
  it('accepts a folder whose every sample matches', async () => {
    const result = await locate(
      {
        kind: 'folder',
        name: 'proj',
        samples: [
          { path: 'src/index.js', size: 'const one = 1;'.length, head: head('const one = 1;') },
          { path: 'package.json', size: '{"name":"proj"}'.length, head: head('{"name":"proj"}') },
        ],
      },
      roots(),
    );

    expect(result.status).toBe('found');
    expect(result.path).toBe(path.join(workspace, 'a', 'proj'));
    expect(result.folder).toBe(result.path);
    expect(result.complete).toBe(true);
    expect(result.visited).toBeGreaterThan(0);
  });

  it('refuses to choose when two folders match', async () => {
    // Both copies hold a 14-byte src/index.js, so a size-only sample fits both.
    const result = await locate(
      { kind: 'folder', name: 'proj', samples: [{ path: 'src/index.js', size: 'const one = 1;'.length }] },
      roots(),
    );

    expect(result.status).toBe('ambiguous');
    expect(result.candidates?.sort()).toEqual(
      [path.join(workspace, 'a', 'proj'), path.join(workspace, 'b', 'proj')].sort(),
    );
    expect(result.path).toBeUndefined();
  });

  it('finds nothing when the content of every sample is wrong', async () => {
    const result = await locate(
      {
        kind: 'folder',
        name: 'proj',
        samples: [{ path: 'src/index.js', size: 'const one = 1;'.length, head: head('const six = 6;') }],
      },
      roots(),
    );
    expect(result.status).toBe('not-found');
  });

  it('rules out a twin copy with the files the browser listed', async () => {
    // Without the listing both copies fit; `package.json` exists in one copy only.
    const result = await locate(
      {
        kind: 'folder',
        name: 'proj',
        samples: [{ path: 'src/index.js', size: 'const one = 1;'.length }],
        entries: [{ path: 'package.json', size: '{"name":"proj"}'.length }],
      },
      roots(),
    );

    expect(result.status).toBe('found');
    expect(result.path).toBe(path.join(workspace, 'a', 'proj'));
  });

  it('finds nothing when a listed file is missing, has another size, or points outside', async () => {
    const sample = { path: 'src/index.js', size: 'const one = 1;'.length };
    const missing = await locate({ kind: 'folder', name: 'proj', samples: [sample], entries: [{ path: 'nope.txt', size: 3 }] }, roots());
    expect(missing.status).toBe('not-found');

    const wrongSize = await locate(
      { kind: 'folder', name: 'proj', samples: [sample], entries: [{ path: 'package.json', size: 999 }] },
      roots(),
    );
    expect(wrongSize.status).toBe('not-found');

    const outside = await locate(
      {
        kind: 'folder',
        name: 'proj',
        samples: [sample],
        entries: [{ path: '../../b/proj/src/index.js', size: 'const one = 1;'.length }],
      },
      roots(),
    );
    expect(outside.status).toBe('not-found');
  });

  it('does not follow a sample out of the candidate', async () => {
    const result = await locate(
      {
        kind: 'folder',
        name: 'proj',
        samples: [{ path: '../../b/proj/src/index.js', size: 'const one = 1;'.length }],
      },
      roots(),
    );
    expect(result.status).toBe('not-found');
  });

  it('does not descend deeper than the depth limit', async () => {
    let deep = workspace;
    for (let depth = 0; depth <= LOCATE_MAX_DEPTH; depth += 1) deep = path.join(deep, `level-${depth}`);
    fs.mkdirSync(path.join(deep, 'leaf'), { recursive: true });
    fs.writeFileSync(path.join(deep, 'leaf', 'file.txt'), 'deep');

    const result = await locate(
      { kind: 'folder', name: 'leaf', samples: [{ path: 'file.txt', size: 4 }] },
      roots(),
    );

    expect(result.status).toBe('not-found');
    expect(result.complete).toBe(true);
  });

  it('matches a file by name, size and head', async () => {
    const result = await locate(
      { kind: 'file', name: 'package.json', size: '{"name":"proj"}'.length, head: head('{"name":"proj"}') },
      roots(),
    );
    expect(result.status).toBe('found');
    expect(result.path).toBe(path.join(workspace, 'a', 'proj', 'package.json'));
    expect(result.folder).toBe(path.join(workspace, 'a', 'proj'));
  });

  it('validates what the browser sends', () => {
    expect(() => validateLocateRequest({ kind: 'folder', name: 'x' })).toThrow(/sample/);
    expect(() => validateLocateRequest({ kind: 'folder', name: 'a/b', samples: [{ path: 'a', size: 1 }] })).toThrow();
    expect(() => validateLocateRequest({ kind: 'folder', name: '..', samples: [{ path: 'a', size: 1 }] })).toThrow();
    expect(() => validateLocateRequest({ kind: 'file', name: '' })).toThrow();
    expect(() =>
      validateLocateRequest({ kind: 'folder', name: 'x', samples: Array.from({ length: 40 }, () => ({ path: 'a', size: 1 })) }),
    ).toThrow(/too many/);
    expect(() =>
      validateLocateRequest({ kind: 'folder', name: 'x', samples: [{ path: 'a', size: 1, head: 'ff'.repeat(2000) }] }),
    ).toThrow(/head/);
    expect(() =>
      validateLocateRequest({
        kind: 'folder',
        name: 'x',
        samples: [{ path: 'a', size: 1 }],
        entries: [{ path: 'a' } as unknown as LocateFile],
      }),
    ).toThrow(/listed/);
    expect(() =>
      validateLocateRequest({
        kind: 'folder',
        name: 'x',
        samples: [{ path: 'a', size: 1 }],
        entries: Array.from({ length: 501 }, () => ({ path: 'a', size: 1 })),
      }),
    ).toThrow(/too many listed/);
  });

  it('searches the usual places plus whatever it is given', () => {
    const found = searchRoots([workspace]);
    expect(found).toContain(path.resolve(workspace));
    expect(found.every((root) => fs.statSync(root).isDirectory())).toBe(true);
    expect(new Set(found).size).toBe(found.length);
  });
});
