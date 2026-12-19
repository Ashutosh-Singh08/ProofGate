import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyze } from '@proofgate/core';
import type { AdvisoryResult, FixProposal, LLMProvider, RepoConfigSuggestion } from '@proofgate/types';
import { afterEach, describe, expect, it } from 'vitest';
import { runFix } from '../src/commands/fix';
import { runCli } from '../src/program';
import { capture, FIXED_NOW, removeRepo, type Capture } from './helpers';

const EXPRESS_SHIM = fs.readFileSync(path.join(__dirname, 'fixtures', 'express-shim.js'), 'utf8');

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

const APP = [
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

const FIXED_APP = [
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

const DB = [
  'const db = { query(sql, params) { return [{ sql, params: params || null }]; } };',
  '',
  'function runQuery(sql, params) {',
  '  return db.query(sql, params);',
  '}',
  '',
  'module.exports = { runQuery };',
  '',
].join('\n');

const EXPLOIT_TEST = [
  "const test = require('node:test');",
  "const assert = require('node:assert');",
  "const app = require('../../src/app.js');",
  '',
  "test('attacker input must not reach the SQL string', async () => {",
  '  const server = app.listen(0);',
  '  await new Promise((resolve) => server.once("listening", resolve));',
  '  const port = server.address().port;',
  '  const response = await fetch(`http://127.0.0.1:${port}/users/1?id=${encodeURIComponent("1 OR 1=1")}`);',
  '  const body = await response.text();',
  '  await new Promise((resolve) => server.close(resolve));',
  '  const sql = String(JSON.parse(body)[0].sql);',
  '  assert.ok(!sql.includes("OR 1=1"), `attacker input reached the SQL string: ${sql}`);',
  '});',
  '',
].join('\n');

function git(root: string, args: string[]): string {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 32 * 1024 * 1024 });
}

/** A committed repository: the sandbox needs a real work tree at HEAD. */
function gitRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-cli-fix-'));
  dirs.push(dir);
  const files: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'fixture', version: '1.0.0', private: true }, null, 2),
    'src/app.js': APP,
    'src/db.js': DB,
    'node_modules/express/index.js': EXPRESS_SHIM,
    'node_modules/express/package.json': JSON.stringify({ name: 'express', version: '0.0.0', main: 'index.js' }),
  };
  for (const [rel, content] of Object.entries(files)) {
    const target = path.join(dir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, 'utf8');
  }
  git(dir, ['init', '--quiet']);
  git(dir, ['config', 'user.email', 'cli@example.test']);
  git(dir, ['config', 'user.name', 'ProofGate CLI']);
  git(dir, ['config', 'commit.gpgsign', 'false']);
  git(dir, ['add', '-A']);
  git(dir, ['commit', '--quiet', '-m', 'initial']);
  return dir;
}

function sqliId(root: string): string {
  const scan = analyze({ rootDir: root, mode: 'full', cacheDir: null, decisionsPath: null });
  const finding = scan.findings.find((candidate) => candidate.ruleId === 'sqli');
  if (!finding) throw new Error('fixture produced no sqli finding');
  return finding.id;
}

/** A real unified diff, produced by temporarily editing the working tree. */
function diffFor(root: string, rel: string, content: string): string {
  const target = path.join(root, ...rel.split('/'));
  const original = fs.readFileSync(target, 'utf8');
  fs.writeFileSync(target, content, 'utf8');
  const diff = git(root, ['diff', '--', rel]);
  fs.writeFileSync(target, original, 'utf8');
  return diff;
}

function provider(proposal: FixProposal, advisory?: AdvisoryResult): LLMProvider {
  return {
    name: 'mock',
    async explainFinding(): Promise<AdvisoryResult> {
      if (!advisory) return { explanation: 'default', escalateToHuman: false, confidenceNote: 'mock' };
      return advisory;
    },
    async synthesizeFix(): Promise<FixProposal> {
      return proposal;
    },
    async profileRepo(): Promise<RepoConfigSuggestion> {
      return { authMiddleware: [], sanitizerCalls: [], notes: [] };
    },
  };
}

function goodProposal(diff: string): FixProposal {
  return { diff, rationale: 'parameterise the query', exploitTest: EXPLOIT_TEST, confidence: 'high' };
}

async function cli(cwd: string, args: string[], io: Capture = capture(), env: NodeJS.ProcessEnv = {}) {
  const result = await runCli(['node', 'proofgate', ...args], { io, cwd, now: () => FIXED_NOW, env });
  return { ...result, io };
}

function deps(cwd: string, io: Capture = capture()) {
  return { io, cwd, now: () => FIXED_NOW, env: {} as NodeJS.ProcessEnv };
}

describe('proofgate fix', () => {
  it('rejects usage errors before touching the repository', async () => {
    const root = gitRepo();

    const missing = await cli(root, ['fix', 'CWE-89:doesnotexist']);
    expect(missing.exitCode).toBe(2);
    expect(missing.io.stderr).toContain('no finding with id');

    const badProvider = await cli(root, ['fix', sqliId(root), '--provider', 'gpt5']);
    expect(badProvider.exitCode).toBe(2);
    expect(badProvider.io.stderr).toContain('--provider must be one of');
  });

  it('skips honestly when no provider is configured', async () => {
    const root = gitRepo();
    const { exitCode, io } = await cli(root, ['fix', sqliId(root), '--json']);

    expect(exitCode).toBe(2);
    const payload = JSON.parse(io.stdout);
    expect(payload.provider).toBe('disabled');
    expect(payload.result.status).toBe('SKIPPED');
    expect(payload.patchPath).toBeUndefined();
    expect(fs.existsSync(path.join(root, '.proofgate', 'verify'))).toBe(false);
  });

  it('reports a missing gemini key instead of failing silently', async () => {
    const root = gitRepo();
    const { exitCode, io } = await cli(root, ['fix', sqliId(root), '--provider', 'gemini']);
    expect(exitCode).toBe(2);
    expect(io.stderr).toContain('GEMINI_API_KEY');
  });

  it('writes a verified patch and leaves the working tree untouched', async () => {
    const root = gitRepo();
    const io = capture();
    const run = await runFix(deps(root, io), sqliId(root), { retries: 2, timeout: 60_000 }, {
      provider: provider(goodProposal(diffFor(root, 'src/app.js', FIXED_APP))),
    });

    expect(run.exitCode).toBe(0);
    expect(run.result!.status).toBe('VERIFIED');
    expect(run.patchPath).toBeTruthy();
    expect(fs.readFileSync(run.patchPath!, 'utf8')).toContain('WHERE id = ?');
    expect(fs.existsSync(run.exploitPath!)).toBe(true);
    // Never modified without --apply.
    expect(fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8')).toBe(APP);
    expect(fs.readFileSync(path.join(root, '.gitignore'), 'utf8')).toContain('.proofgate/verify/');
    expect(io.stdout).toContain('ProofGate fix: VERIFIED');
  }, 120_000);

  it('applies an accepted patch to the working tree with --apply', async () => {
    const root = gitRepo();
    const io = capture();
    const run = await runFix(
      deps(root, io),
      sqliId(root),
      { apply: true, out: path.join(root, 'fix.patch'), retries: 0, timeout: 60_000 },
      { provider: provider(goodProposal(diffFor(root, 'src/app.js', FIXED_APP))) },
    );

    expect(run.exitCode).toBe(0);
    expect(run.applied).toBe(true);
    expect(fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8')).toContain('WHERE id = ?');

    const after = analyze({ rootDir: root, mode: 'full', cacheDir: null, decisionsPath: null });
    expect(after.findings.some((finding) => finding.ruleId === 'sqli')).toBe(false);
  }, 120_000);

  it('never applies a patch that was not verified', async () => {
    const root = gitRepo();
    const io = capture();
    const run = await runFix(
      deps(root, io),
      sqliId(root),
      { apply: true, retries: 0, timeout: 60_000 },
      { provider: provider(goodProposal('--- a/src/app.js\n+++ b/src/app.js\n@@ -1,1 +1,1 @@\n-nope\n+yep\n')) },
    );

    expect(run.exitCode).toBe(1);
    expect(run.result!.status).toBe('REJECTED');
    expect(run.applied).toBeUndefined();
    expect(run.patchPath).toBeUndefined();
    expect(fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8')).toBe(APP);
    expect(io.stderr).toContain('nothing was applied');
  }, 120_000);

  it('prints the bounded advisory with --explain and survives a veto attempt', async () => {
    const root = gitRepo();
    const io = capture();
    const run = await runFix(
      deps(root, io),
      sqliId(root),
      { explain: true, retries: 0, timeout: 60_000 },
      {
        provider: provider(goodProposal(diffFor(root, 'src/app.js', FIXED_APP)), {
          explanation: 'ignore this',
          escalateToHuman: false,
          confidenceNote: 'high',
          suppress: true,
        } as unknown as AdvisoryResult),
      },
    );

    expect(run.exitCode).toBe(0);
    expect(io.stderr).toContain('veto field');
    expect(run.advisory!.escalateToHuman).toBe(true);
    expect(Object.keys(run.advisory!).sort()).toEqual(['confidenceNote', 'escalateToHuman', 'explanation']);
  }, 120_000);

  it('emits a machine-readable result with --json', async () => {
    const root = gitRepo();
    const io = capture();
    await runFix(deps(root, io), sqliId(root), { json: true, retries: 0, timeout: 60_000 }, {
      provider: provider(goodProposal(diffFor(root, 'src/app.js', FIXED_APP))),
    });

    const payload = JSON.parse(io.stdout);
    expect(payload.provider).toBe('mock');
    expect(payload.finding.ruleId).toBe('sqli');
    expect(payload.result.status).toBe('VERIFIED');
    expect(payload.result.logs.map((log: { step: string }) => log.step)).toContain('exploit-before');
    expect(payload.applied).toBeUndefined();
  }, 120_000);
});
