import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeRepo } from '../../src/index';
import { ANALYZER_VERSION } from '../../src/cache/ast-cache';
import { collectRepos, makeRepo } from './helpers';

const repos = collectRepos();
afterEach(() => repos.cleanup());

const APP = {
  'src/app.js': [
    "const express = require('express');",
    "const { runQuery } = require('./db');",
    'const app = express();',
    "app.get('/users/:id', (req, res) => res.json(runQuery('SELECT * FROM users WHERE id = ' + req.params.id)));",
    'module.exports = app;',
    '',
  ].join('\n'),
  'src/db.js': ['const db = { query(sql) { return sql; } };', 'function runQuery(sql) { return db.query(sql); }', 'module.exports = { runQuery };', ''].join('\n'),
};

const CORRUPTIONS: Array<{ name: string; content: string }> = [
  { name: 'truncated JSON', content: '{"schemaVersion":1,"analyzerVersion":"' + ANALYZER_VERSION + '","entries":{"a"' },
  { name: 'binary garbage', content: '\u0000\u0001\u0002 not json at all' },
  { name: 'empty file', content: '' },
  { name: 'wrong top-level type', content: '[]' },
  { name: 'entries of the wrong shape', content: JSON.stringify({ schemaVersion: 1, analyzerVersion: ANALYZER_VERSION, entries: 'nope' }) },
  {
    name: 'poisoned summary entries',
    content: JSON.stringify({
      schemaVersion: 1,
      analyzerVersion: ANALYZER_VERSION,
      entries: { somekey: { fn: { functionId: 'fn', paramToSinkHits: 'not-an-object', paramToReturn: 3, unconditionalSinkHits: null, sanitizedParams: [], returnsTainted: true, iterations: 1, widened: false } } },
    }),
  },
];

describe('corrupt cache', () => {
  for (const corruption of CORRUPTIONS) {
    it(`recovers from ${corruption.name}`, () => {
      const root = repos.track(makeRepo(APP));
      const baseline = analyzeRepo({ rootDir: root, cacheDir: null });

      const cacheDir = path.join(root, '.proofgate');
      fs.mkdirSync(cacheDir, { recursive: true });
      fs.writeFileSync(path.join(cacheDir, 'cache.json'), corruption.content, 'utf8');

      const result = analyzeRepo({ rootDir: root });
      expect(result.findings.map((finding) => finding.id).sort()).toEqual(baseline.findings.map((finding) => finding.id).sort());
      expect(result.cacheHits).toBe(0);

      // The scan must leave a usable cache behind.
      const rewritten = JSON.parse(fs.readFileSync(path.join(cacheDir, 'cache.json'), 'utf8')) as { analyzerVersion: string };
      expect(rewritten.analyzerVersion).toBe(ANALYZER_VERSION);
    });
  }

  it('does not trust a cache entry whose summaries are internally inconsistent', () => {
    const root = repos.track(makeRepo(APP));
    const cacheDir = path.join(root, '.proofgate');
    fs.mkdirSync(cacheDir, { recursive: true });

    const baseline = analyzeRepo({ rootDir: root, cacheDir: null });
    const tampered = {
      schemaVersion: 1,
      analyzerVersion: ANALYZER_VERSION,
      entries: {
        poisoned: {
          'src/db.js#runQuery@3': {
            functionId: 'src/db.js#runQuery@3',
            paramToSinkHits: { 0: [{ sinkType: 'NOT_A_SINK', callee: 'x' }] },
            paramToReturn: { 0: true },
            unconditionalSinkHits: [],
            sanitizedParams: [],
            returnsTainted: true,
            iterations: 1,
            widened: false,
          },
        },
      },
    };
    fs.writeFileSync(path.join(cacheDir, 'cache.json'), JSON.stringify(tampered), 'utf8');

    const result = analyzeRepo({ rootDir: root });
    expect(result.findings.map((finding) => finding.id).sort()).toEqual(baseline.findings.map((finding) => finding.id).sort());
  });

  it('keeps the cache file valid when the scan itself is interrupted mid-write', () => {
    const root = repos.track(makeRepo(APP));
    const cacheDir = path.join(root, '.proofgate');
    fs.mkdirSync(cacheDir, { recursive: true });

    analyzeRepo({ rootDir: root });
    const afterFirst = fs.readFileSync(path.join(cacheDir, 'cache.json'), 'utf8');
    expect(() => JSON.parse(afterFirst)).not.toThrow();

    // A stale `.tmp` from a crashed writer must not break the next run.
    fs.writeFileSync(path.join(cacheDir, `cache.json.${process.pid}.tmp`), '{"partial', 'utf8');
    const second = analyzeRepo({ rootDir: root });
    expect(second.cacheHits).toBeGreaterThan(0);
    expect(() => JSON.parse(fs.readFileSync(path.join(cacheDir, 'cache.json'), 'utf8'))).not.toThrow();
  });
});
