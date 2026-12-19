import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AdvisoryResult, FixProposal, LLMProvider, RepoConfigSuggestion } from '@proofgate/types';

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

export function commitAll(dir: string, message: string): void {
  git(dir, ['add', '-A']);
  git(dir, ['commit', '--quiet', '-m', message]);
}

/** A committed git repository in a temp directory. */
export function makeRepo(files: Record<string, string> = {}, commit = true): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-lsp-'));
  git(dir, ['init', '--quiet']);
  git(dir, ['config', 'user.email', 'lsp@example.test']);
  git(dir, ['config', 'user.name', 'ProofGate LSP']);
  git(dir, ['config', 'commit.gpgsign', 'false']);

  writeFiles(dir, files);
  if (commit) commitAll(dir, 'initial');
  return dir;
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

export const EXPLOIT_TEST = [
  "const test = require('node:test');",
  "const assert = require('node:assert');",
  '// Written to .proofgate/verify/, two directories below the repo root.',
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
  '  const rows = JSON.parse(body);',
  '  const sql = String(rows[0].sql);',
  '  assert.ok(!sql.includes("OR 1=1"), `attacker input reached the SQL string: ${sql}`);',
  '});',
  '',
].join('\n');

export const PACKAGE_JSON = JSON.stringify({ name: 'fixture', version: '1.0.0', private: true }, null, 2);

export const VACUOUS_EXPLOIT_TEST = [
  "const test = require('node:test');",
  "const assert = require('node:assert');",
  '',
  "test('nothing to prove', () => {",
  '  assert.ok(true);',
  '});',
  '',
].join('\n');
/** The whole vulnerable fixture, ready to be committed. */
export function vulnerableRepoFiles(): Record<string, string> {
  return {
    ...EXPRESS_PACKAGE,
    'package.json': PACKAGE_JSON,
    'src/app.js': VULNERABLE_APP,
    'src/db.js': DB_MODULE,
  };
}

/** Produce a real unified diff by temporarily editing the working tree. */
export function diffOf(dir: string, rel: string, content: string): string {
  const target = path.join(dir, ...rel.split('/'));
  const original = fs.readFileSync(target, 'utf8');
  fs.writeFileSync(target, content, 'utf8');
  const diff = git(dir, ['diff', '--', rel]);
  fs.writeFileSync(target, original, 'utf8');
  return diff;
}

export interface MockProvider {
  provider: LLMProvider;
  calls(): number;
}

/** An injected provider: no network, fully deterministic. */
export function mockProvider(proposal: FixProposal | ((attempt: number) => FixProposal)): MockProvider {
  let count = 0;
  return {
    calls: () => count,
    provider: {
      name: 'mock',
      async explainFinding(): Promise<AdvisoryResult> {
        return { explanation: '', escalateToHuman: false, confidenceNote: '' };
      },
      async synthesizeFix(): Promise<FixProposal> {
        count += 1;
        return typeof proposal === 'function' ? proposal(count) : proposal;
      },
      async profileRepo(): Promise<RepoConfigSuggestion> {
        return { authMiddleware: [], sanitizerCalls: [], notes: [] };
      },
    },
  };
}

export function goodProposal(diff: string, exploitTest: string = EXPLOIT_TEST): FixProposal {
  return { diff, rationale: 'parameterise the query', exploitTest, confidence: 'high' };
}
