import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyze } from '@proofgate/core';
import type { AdvisoryResult, FixProposal, LLMProvider, RepoConfigSuggestion, SandboxRunner } from '@proofgate/types';
import { afterEach, describe, expect, it } from 'vitest';
import { createSandboxRunner, runFix, SANDBOXES } from '../src/commands/fix';
import { runCli } from '../src/program';
import { capture, FIXED_NOW, removeRepo, type Capture } from './helpers';

/**
 * `--sandbox git|docker` (milestone 9).
 *
 * The flag-level tests are fast and always run. The one test that actually
 * starts containers is skipped with a printed reason when the daemon or the
 * sandbox image is unavailable.
 */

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
  '',
  '});',
  '',
  'module.exports = app;',
  '',
].join('\n');

const FIXED_APP = APP.replace(
  "  const sql = 'SELECT * FROM users WHERE id = ' + req.query.id;\n  const rows = runQuery(sql);",
  "  const rows = runQuery('SELECT * FROM users WHERE id = ?', [req.query.id]);",
);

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

function gitRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-cli-sandbox-'));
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

function diffFor(root: string, rel: string, content: string): string {
  const target = path.join(root, ...rel.split('/'));
  const original = fs.readFileSync(target, 'utf8');
  fs.writeFileSync(target, content, 'utf8');
  const diff = git(root, ['diff', '--', rel]);
  fs.writeFileSync(target, original, 'utf8');
  return diff;
}

function provider(proposal: FixProposal): LLMProvider {
  return {
    name: 'mock',
    async explainFinding(): Promise<AdvisoryResult> {
      return { explanation: '', escalateToHuman: false, confidenceNote: 'mock' };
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

function deps(cwd: string, io: Capture = capture()) {
  return { io, cwd, now: () => FIXED_NOW, env: {} as NodeJS.ProcessEnv };
}

async function cli(cwd: string, args: string[], io: Capture = capture()) {
  const result = await runCli(['node', 'proofgate', ...args], { io, cwd, now: () => FIXED_NOW, env: {} });
  return { ...result, io };
}

/** A runner that reports itself unavailable — no daemon needed. */
function unavailableDockerSandbox(): SandboxRunner {
  return {
    kind: 'docker',
    async available() {
      return { ok: false, reason: 'the docker daemon is not reachable (probe)' };
    },
    async prepare() {
      throw new Error('must not be called');
    },
    async exec() {
      throw new Error('must not be called');
    },
    async destroy() {
      /* nothing */
    },
  };
}

/* ------------------------------------------------------------------ docker */

function tryExec(command: string, args: string[], timeout = 60_000): boolean {
  try {
    execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout });
    return true;
  } catch {
    return false;
  }
}

const dockerUsable =
  tryExec('docker', ['info', '--format', '{{.OSType}}']) && tryExec('docker', ['image', 'inspect', 'proofgate/sandbox:node22']);
if (!dockerUsable) {
  // eslint-disable-next-line no-console
  console.warn('[fix-sandbox.test] the real --sandbox docker test is skipped: docker daemon or proofgate/sandbox:node22 image unavailable');
}

/* ------------------------------------------------------------------- tests */

describe('proofgate fix --sandbox', () => {
  it('accepts only git and docker', () => {
    expect([...SANDBOXES]).toEqual(['git', 'docker']);
  });

  it('rejects an unknown sandbox before touching the repository', async () => {
    const root = gitRepo();
    const { exitCode, io } = await cli(root, ['fix', sqliId(root), '--sandbox', 'podman']);
    expect(exitCode).toBe(2);
    expect(io.stderr).toContain('--sandbox must be one of: git, docker');
  });

  it('maps the flag to a runner: git keeps the default worktree, docker builds a container runner', () => {
    const root = gitRepo();
    expect(createSandboxRunner('git', root)).toBeUndefined();

    const dockerRunner = createSandboxRunner('docker', root, 1_000);
    expect(dockerRunner?.kind).toBe('docker');
  }, 60_000);

  it('defaults to the git worktree sandbox and still verifies', async () => {
    const root = gitRepo();
    const io = capture();
    const run = await runFix(
      deps(root, io),
      sqliId(root),
      { retries: 0, timeout: 60_000, json: true },
      { provider: provider(goodProposal(diffFor(root, 'src/app.js', FIXED_APP))) },
    );

    expect(run.exitCode).toBe(0);
    expect(run.result!.status).toBe('VERIFIED');
    expect(JSON.parse(io.stdout).sandbox).toBe('git');
  }, 180_000);

  it('reports an unavailable docker sandbox honestly instead of failing the run', async () => {
    const root = gitRepo();
    const io = capture();
    const run = await runFix(
      deps(root, io),
      sqliId(root),
      { sandbox: 'docker', retries: 0, timeout: 60_000 },
      { provider: provider(goodProposal(diffFor(root, 'src/app.js', FIXED_APP))), sandbox: unavailableDockerSandbox() },
    );

    expect(run.exitCode).toBe(2);
    expect(run.result!.status).toBe('SKIPPED');
    expect(run.result!.summary).toContain('No sandbox available');
    expect(run.result!.summary).toContain('docker daemon is not reachable');
    expect(run.patchPath).toBeUndefined();
    expect(io.stdout).toContain('sandbox   docker');
  }, 60_000);

  it.skipIf(!dockerUsable)('verifies through the real docker sandbox', async () => {
    const root = gitRepo();
    const io = capture();
    const run = await runFix(
      deps(root, io),
      sqliId(root),
      { sandbox: 'docker', retries: 0, timeout: 120_000, json: true },
      { provider: provider(goodProposal(diffFor(root, 'src/app.js', FIXED_APP))) },
    );

    if (run.result!.status !== 'VERIFIED') {
      // eslint-disable-next-line no-console
      console.error(JSON.stringify(run.result, null, 2).slice(0, 8000));
    }

    expect(run.exitCode).toBe(0);
    expect(run.result!.status).toBe('VERIFIED');
    expect(JSON.parse(io.stdout).sandbox).toBe('docker');
    // The host repository is untouched, exactly as with the worktree sandbox.
    // (runFix adds `.proofgate/verify/` to .gitignore when it writes a patch.)
    expect(fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8')).toBe(APP);
    expect(git(root, ['status', '--porcelain', '--untracked-files=no']).trim()).toBe('');
  }, 600_000);
});
