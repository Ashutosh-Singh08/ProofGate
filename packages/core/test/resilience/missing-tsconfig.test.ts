import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseConfig } from '@proofgate/types';
import { analyzeRepo, indexRepository } from '../../src/index';
import { collectRepos, makeRepo, writeFiles } from './helpers';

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

describe('missing or broken tsconfig', () => {
  it('falls back to zero-config options when there is no tsconfig', () => {
    const root = repos.track(makeRepo(APP));

    const { repo } = indexRepository({ rootDir: root, config: parseConfig({}).config });
    expect(repo.usedTsconfig).toBe(false);
    expect(repo.fileIRs.map((fileIR) => fileIR.filePath).sort()).toEqual(['src/app.js', 'src/db.js']);

    const result = analyzeRepo({ rootDir: root });
    expect(result.findings.some((finding) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('falls back and warns when tsconfig.json is not valid JSON', () => {
    const root = repos.track(makeRepo({ ...APP, 'tsconfig.json': '{ "compilerOptions": { "target": ' }));
    const { repo } = indexRepository({ rootDir: root, config: parseConfig({}).config });

    expect(repo.usedTsconfig).toBe(false);
    expect(repo.warnings.join(' ')).toContain('tsconfig.json');
    expect(analyzeRepo({ rootDir: root }).findings.length).toBeGreaterThan(0);
  });

  it('falls back and warns when tsconfig.json points at a wrong file layout', () => {
    const root = repos.track(
      makeRepo({
        ...APP,
        'tsconfig.json': JSON.stringify({ compilerOptions: { rootDir: 'nope', outDir: 'nope', types: ['definitely-not-installed'] } }),
      }),
    );
    const { repo } = indexRepository({ rootDir: root, config: parseConfig({}).config });
    // Discovery is ProofGate's own, so a restrictive tsconfig cannot hide code.
    expect(repo.fileIRs.some((fileIR) => fileIR.filePath === 'src/app.js')).toBe(true);
  });

  it('honours an explicit tsconfigPath of null', () => {
    const root = repos.track(makeRepo({ ...APP, 'tsconfig.json': JSON.stringify({ compilerOptions: { target: 'ES2015' } }) }));
    const { repo } = indexRepository({ rootDir: root, config: parseConfig({}).config, tsconfigPath: null });
    expect(repo.usedTsconfig).toBe(false);
  });

  it('ignores a tsconfig that excludes every source file', () => {
    const root = repos.track(makeRepo(APP));
    writeFiles(root, { 'tsconfig.json': JSON.stringify({ include: ['nothing/**/*.ts'], compilerOptions: { strict: true } }) });

    const result = analyzeRepo({ rootDir: root });
    expect(result.filesConsidered).toContain('src/app.js');
    expect(result.findings.some((finding) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('reads a tsconfig with comments and trailing commas', () => {
    const root = repos.track(
      makeRepo({
        ...APP,
        'tsconfig.json': '{\n  // comment\n  "compilerOptions": { "target": "ES2020", },\n}',
      }),
    );
    const { repo } = indexRepository({ rootDir: root, config: parseConfig({}).config });
    expect(repo.usedTsconfig).toBe(true);
    expect(fs.existsSync(path.join(root, 'tsconfig.json'))).toBe(true);
  });
});
