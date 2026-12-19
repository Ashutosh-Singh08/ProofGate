import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyze } from '../src/index';
import { ANALYZER_VERSION, resolveCacheDir } from '../src/cache/ast-cache';
import { exists, makeRepo, readJson, removeRepo, VULNERABLE_APP, writeFile } from './tmp';

const created: string[] = [];
function repo(files: Record<string, string> = VULNERABLE_APP): string {
  const dir = makeRepo(files);
  created.push(dir);
  return dir;
}

afterEach(() => {
  while (created.length > 0) removeRepo(created.pop()!);
});

function sqli(result: ReturnType<typeof analyze>): unknown[] {
  return result.findings.filter((finding) => finding.ruleId === 'sqli');
}

describe('AST summary cache', () => {
  it('reuses summaries on an unchanged repo and produces identical findings', () => {
    const root = repo();

    const cold = analyze({ rootDir: root, mode: 'full', cacheDir: path.join(root, '.proofgate') });
    const warm = analyze({ rootDir: root, mode: 'full', cacheDir: path.join(root, '.proofgate') });

    expect(cold.cacheHits).toBe(0);
    expect(cold.cacheMisses).toBeGreaterThan(0);
    expect(warm.cacheHits).toBe(cold.cacheMisses);
    expect(warm.cacheMisses).toBe(0);
    expect(warm.findings).toEqual(cold.findings);
    expect(exists(root, '.proofgate/cache.json')).toBe(true);
  });

  it('invalidates entries when a file in the dependency closure changes', () => {
    const root = repo();
    const cacheDir = path.join(root, '.proofgate');

    const before = analyze({ rootDir: root, mode: 'full', cacheDir });
    expect(sqli(before)).toHaveLength(1);

    // Same handler, but the shared helper no longer reaches a SQL sink.
    writeFile(
      root,
      'src/db.js',
      [
        'function runQuery(sql) {',
        '  return String(sql);',
        '}',
        '',
        'module.exports = { runQuery };',
        '',
      ].join('\n'),
    );

    const after = analyze({ rootDir: root, mode: 'full', cacheDir });
    expect(after.cacheMisses).toBeGreaterThan(0);
    expect(sqli(after)).toHaveLength(0);
  });

  it('ignores a comment-only change for findings but still re-analyses', () => {
    const root = repo();
    const cacheDir = path.join(root, '.proofgate');

    const before = analyze({ rootDir: root, mode: 'full', cacheDir });
    // Content hash changes (so this is a cache miss) but structure does not.
    writeFile(root, 'src/db.js', `${readFileText(root, 'src/db.js')}\n// touched\n`);
    const after = analyze({ rootDir: root, mode: 'full', cacheDir });

    expect(after.cacheMisses).toBeGreaterThan(0);
    expect(after.findings.map((finding) => finding.id)).toEqual(before.findings.map((finding) => finding.id));
  });

  it('recovers from a corrupt cache file instead of failing', () => {
    const root = repo();
    const cacheDir = path.join(root, '.proofgate');
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(path.join(cacheDir, 'cache.json'), '{"schemaVersion":1,"entries":', 'utf8');

    const result = analyze({ rootDir: root, mode: 'full', cacheDir });

    expect(result.warnings.join(' ')).toContain('corrupt');
    expect(sqli(result)).toHaveLength(1);

    const rewritten = readJson(root, '.proofgate/cache.json') as { analyzerVersion: string; entries: Record<string, unknown> };
    expect(rewritten.analyzerVersion).toBe(ANALYZER_VERSION);
    expect(Object.keys(rewritten.entries).length).toBeGreaterThan(0);
  });

  it('discards a cache written by a different analyser version', () => {
    const root = repo();
    const cacheDir = path.join(root, '.proofgate');
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(
      path.join(cacheDir, 'cache.json'),
      JSON.stringify({ schemaVersion: 1, analyzerVersion: 'from-the-future', entries: { deadbeef: { fn: { functionId: 'fn' } } } }),
      'utf8',
    );

    const result = analyze({ rootDir: root, mode: 'full', cacheDir });
    expect(result.cacheHits).toBe(0);
    expect(sqli(result)).toHaveLength(1);
  });

  it('can be switched off entirely', () => {
    const root = repo();
    const result = analyze({ rootDir: root, mode: 'full', cacheDir: null });

    expect(result.cacheHits).toBe(0);
    expect(result.cacheMisses).toBeGreaterThan(0);
    expect(exists(root, '.proofgate/cache.json')).toBe(false);
  });

  it('never creates .proofgate in a repository that has not opted in', () => {
    const root = repo();
    expect(resolveCacheDir(root, undefined)).toBeNull();

    const result = analyze({ rootDir: root, mode: 'full' });
    expect(result.cacheHits).toBe(0);
    expect(exists(root, '.proofgate')).toBe(false);
  });

  it('uses .proofgate by default once the directory exists', () => {
    const root = repo();
    fs.mkdirSync(path.join(root, '.proofgate'), { recursive: true });
    expect(resolveCacheDir(root, undefined)).toBe(path.join(root, '.proofgate'));

    analyze({ rootDir: root, mode: 'full' });
    const second = analyze({ rootDir: root, mode: 'full' });
    expect(second.cacheHits).toBeGreaterThan(0);
  });
});

function readFileText(root: string, rel: string): string {
  return fs.readFileSync(path.join(root, ...rel.split('/')), 'utf8');
}
