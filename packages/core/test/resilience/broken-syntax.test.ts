import { afterEach, describe, expect, it } from 'vitest';
import { parseConfig } from '@proofgate/types';
import { analyzeRepo, indexRepository } from '../../src/index';
import { collectRepos, makeRepo, writeFiles } from './helpers';

const repos = collectRepos();
afterEach(() => repos.cleanup());

describe('broken syntax', () => {
  it('analyses a file with syntax errors through partial AST recovery', () => {
    const root = repos.track(
      makeRepo({
        'src/broken.js': [
          "const express = require('express');",
          'const app = express();',
          "app.get('/x', (req, res) => {",
          "  const sql = 'SELECT * FROM t WHERE id = ' + req.query.id",
          '  res.json(db.query(sql));',
          '',
        ].join('\n'),
        'src/clean.js': ['const { runQuery } = require("./db");', 'function handler(x) { return runQuery(x); }', 'module.exports = { handler };', ''].join('\n'),
        'src/db.js': ['const db = { query(sql) { return sql; } };', 'function runQuery(sql) { return db.query(sql); }', 'module.exports = { runQuery };', ''].join('\n'),
      }),
    );

    const indexed = indexRepository({ rootDir: root, config: parseConfig({}).config });
    const broken = indexed.repo.fileIRs.find((fileIR) => fileIR.filePath === 'src/broken.js')!;
    expect(broken.partial).toBe(true);
    expect(broken.warnings.join(' ')).toContain('syntax error');

    const result = analyzeRepo({ rootDir: root });
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.warnings.join(' ')).toContain('syntax error');
  });

  it('survives a file that is not JavaScript at all', () => {
    const root = repos.track(
      makeRepo({
        'src/garbage.js': '<<<<>>>><<< not code at all ]]] {{{ %%% @@@',
        'src/app.js': [
          "const express = require('express');",
          'const app = express();',
          "app.get('/ok', (req, res) => res.json({ ok: true }));",
          'module.exports = app;',
          '',
        ].join('\n'),
      }),
    );

    const result = analyzeRepo({ rootDir: root });
    expect(result.gateStatus).toBe('PASS');
    expect(result.routesScanned).toBe(1);
  });

  it('returns a result rather than throwing on an empty repository', () => {
    const root = repos.track(makeRepo({}));
    const result = analyzeRepo({ rootDir: root });
    expect(result.findings).toEqual([]);
    expect(result.gateStatus).toBe('PASS');
    expect(result.filesTotal).toBe(0);
  });

  it('returns a result rather than throwing when the root does not exist', () => {
    const root = repos.track(makeRepo({}));
    const missing = `${root}/does-not-exist`;
    const result = analyzeRepo({ rootDir: missing });
    expect(result.findings).toEqual([]);
    expect(result.warnings.join(' ')).toContain('could not read directory');
  });

  it('keeps analysing other files when one file throws the parser off', () => {
    const root = repos.track(makeRepo({}));
    writeFiles(root, {
      'src/unterminated.js': "const a = 'unterminated string\nfunction f( { return 1;",
      'src/vuln.js': [
        "const express = require('express');",
        "const { runQuery } = require('./db');",
        'const app = express();',
        "app.get('/v', (req, res) => res.json(runQuery('SELECT ' + req.query.q)));",
        'module.exports = app;',
        '',
      ].join('\n'),
      'src/db.js': ['const db = { query(sql) { return sql; } };', 'function runQuery(sql) { return db.query(sql); }', 'module.exports = { runQuery };', ''].join('\n'),
    });

    const result = analyzeRepo({ rootDir: root });
    expect(result.findings.some((finding) => finding.ruleId === 'sqli')).toBe(true);
  });
});
