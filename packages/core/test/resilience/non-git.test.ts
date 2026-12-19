import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyze, analyzeStagedDiff } from '../../src/index';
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

describe('non-git directories', () => {
  it('degrades a staged scan to a full scan outside a git repository', () => {
    const root = repos.track(makeRepo(APP));

    const result = analyzeStagedDiff({ rootDir: root });
    expect(result.mode).toBe('full');
    expect(result.warnings.join(' ')).toContain('falling back to a full scan');
    expect(result.findings.some((finding) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('degrades when .git exists but is broken', () => {
    const root = repos.track(makeRepo(APP));
    fs.writeFileSync(path.join(root, '.git'), 'gitdir: ./definitely-not-a-repo\n', 'utf8');

    const result = analyzeStagedDiff({ rootDir: root });
    expect(result.mode).toBe('full');
    expect(result.warnings.join(' ')).toContain('git failed');
  });

  it('degrades a range scan when the refs do not exist', () => {
    const root = repos.track(makeRepo(APP));
    const result = analyze({ rootDir: root, mode: 'range', baseRef: 'nope-base', headRef: 'nope-head' });

    expect(result.mode).toBe('full');
    expect(result.warnings.join(' ')).toContain('git failed');
  });

  it('never throws when git is missing and the analysis is otherwise normal', () => {
    const root = repos.track(makeRepo(APP));
    const result = analyzeStagedDiff({ rootDir: root, cacheDir: null, decisionsPath: null });

    expect(result.gateStatus).toBe('BLOCK');
    expect(result.filesRead).toBe(2);
  });
});
