import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const EXPRESS_SHIM = fs.readFileSync(path.join(__dirname, 'fixtures', 'express-shim.js'), 'utf8');

export function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const target = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, 'utf8');
  }
}

export function git(root: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 32 * 1024 * 1024,
  });
}

export function makeRepo(files: Record<string, string> = {}, commit = true): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-verifier-'));
  git(dir, ['init', '--quiet']);
  git(dir, ['config', 'user.email', 'verifier@example.test']);
  git(dir, ['config', 'user.name', 'ProofGate Verifier']);
  git(dir, ['config', 'commit.gpgsign', 'false']);

  writeFiles(dir, files);
  if (commit) commitAll(dir, 'initial');
  return dir;
}

export function commitAll(dir: string, message: string): void {
  git(dir, ['add', '-A']);
  git(dir, ['commit', '--quiet', '-m', message]);
}

export function removeRepo(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

/* ------------------------------------------------------------- fixtures */

export const EXPRESS_PACKAGE: Record<string, string> = {
  'node_modules/express/index.js': EXPRESS_SHIM,
  'node_modules/express/package.json': JSON.stringify({ name: 'express', version: '0.0.0', main: 'index.js' }),
};

export const DB_MODULE = [
  'const db = { query(sql, params) { return [{ sql, params: params || null }]; } };',
  '',
  'function runQuery(sql, params) {',
  '  return db.query(sql, params);',
  '}',
  '',
  'module.exports = { runQuery };',
  '',
].join('\n');

export const VULNERABLE_APP = [
  "const express = require('express');",
  "const { runQuery } = require('./db');",
  '',
  'const app = express();',
  '',
  "app.get('/users/:id', (req, res) => {",
  "  const sql = 'SELECT * FROM users WHERE id = ' + req.query.id;",
  '  const rows = runQuery(sql);',
  '  res.end(JSON.stringify(rows));',
  '});',
  '',
  'module.exports = app;',
  '',
].join('\n');

export const FIXED_APP = [
  "const express = require('express');",
  "const { runQuery } = require('./db');",
  '',
  'const app = express();',
  '',
  "app.get('/users/:id', (req, res) => {",
  "  const rows = runQuery('SELECT * FROM users WHERE id = ?', [req.query.id]);",
  '  res.end(JSON.stringify(rows));',
  '});',
  '',
  'module.exports = app;',
  '',
].join('\n');

/** Same sink, still vulnerable — an "ineffective" patch for the retry test. */
export const INEFFECTIVE_DB = [
  'const db = { query(sql, params) { return [{ sql, params: params || null }]; } };',
  '',
  'function runQuery(sql, params) {',
  '  const statement = sql;',
  '  return db.query(statement, params);',
  '}',
  '',
  'module.exports = { runQuery };',
  '',
].join('\n');

export const EXPLOIT_TEST = [
  "const test = require('node:test');",
  "const assert = require('node:assert');",
  "// This file is written to .proofgate/verify/, two directories below the repo root.",
  "const app = require('../../src/app.js');",
  '',
  "test('attacker input must not reach the SQL string', async () => {",
  '  const server = app.listen(0);',
  '  await new Promise((resolve) => server.once("listening", resolve));',
  '  const port = server.address().port;',
  '  const response = await fetch(`http://127.0.0.1:${port}/users/1?id=${encodeURIComponent("1 OR 1=1")}`);',
  '  const body = await response.text();',
  '  await new Promise((resolve) => server.close(resolve));',
  '',
  '  // The payload must not end up inside the SQL text (parameters are fine).',
  '  const rows = JSON.parse(body);',
  '  const sql = String(rows[0].sql);',
  '  assert.ok(!sql.includes("OR 1=1"), `attacker input reached the SQL string: ${sql}`);',
  '});',
  '',
].join('\n');

export const VACUOUS_EXPLOIT_TEST = [
  "const test = require('node:test');",
  "const assert = require('node:assert');",
  '',
  "test('nothing to prove', () => {",
  '  assert.ok(true);',
  '});',
  '',
].join('\n');

/** A "test suite" that fails because no database is reachable. */
export const INFRA_TEST_SCRIPT = [
  "const net = require('node:net');",
  '',
  "const socket = net.connect(1, '127.0.0.1');",
  "socket.on('error', (error) => {",
  '  console.error(`${error.code}: could not reach the test database`);',
  '  process.exit(1);',
  '});',
  'socket.on("connect", () => {',
  '  console.log("unexpectedly connected");',
  '  process.exit(0);',
  '});',
  '',
].join('\n');

export const PACKAGE_JSON = JSON.stringify({ name: 'fixture', version: '1.0.0', private: true }, null, 2);
