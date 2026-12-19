import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * Throw-away repositories for tests.
 *
 * They live in the OS temp directory on purpose: they must be *outside* any
 * git work tree so staged-mode degradation can be exercised honestly.
 */

export function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const target = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, 'utf8');
  }
}

export function makeRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-test-'));
  writeFiles(dir, files);
  return dir;
}

export function writeFile(root: string, rel: string, content: string): void {
  writeFiles(root, { [rel]: content });
}

export function readFile(root: string, rel: string): string {
  return fs.readFileSync(path.join(root, ...rel.split('/')), 'utf8');
}

export function readJson(root: string, rel: string): unknown {
  return JSON.parse(readFile(root, rel)) as unknown;
}

export function exists(root: string, rel: string): boolean {
  return fs.existsSync(path.join(root, ...rel.split('/')));
}

export function removeRepo(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

/** Minimal vulnerable Express app used by several tests. */
export const VULNERABLE_APP: Record<string, string> = {
  'src/app.js': [
    "const express = require('express');",
    "const { runQuery } = require('./db');",
    '',
    'const app = express();',
    '',
    "app.get('/users/:id', (req, res) => {",
    "  const sql = 'SELECT * FROM users WHERE id = ' + req.params.id;",
    '  const rows = runQuery(sql);',
    '  return res.json(rows);',
    '});',
    '',
    'module.exports = app;',
    '',
  ].join('\n'),
  'src/db.js': [
    'const db = { query(sql) { return sql; } };',
    '',
    'function runQuery(sql) {',
    '  return db.query(sql);',
    '}',
    '',
    'module.exports = { runQuery };',
    '',
  ].join('\n'),
};
