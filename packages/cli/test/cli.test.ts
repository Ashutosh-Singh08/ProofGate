import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runUi } from '../src/commands/ui';
import { runCli } from '../src/program';
import { capture, FIXED_NOW, makeRepo, removeRepo, VULNERABLE_APP, type Capture } from './helpers';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

function repo(files: Record<string, string> = VULNERABLE_APP): string {
  const dir = makeRepo(files);
  dirs.push(dir);
  return dir;
}

async function cli(cwd: string, args: string[], io: Capture = capture(), env: NodeJS.ProcessEnv = {}) {
  const result = await runCli(['node', 'proofgate', ...args], { io, cwd, now: () => FIXED_NOW, env });
  return { ...result, io };
}

function readJson(target: string): any {
  return JSON.parse(fs.readFileSync(target, 'utf8'));
}

describe('proofgate init', () => {
  it('creates the config, an empty decision store and .gitignore entries', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, ['init']);

    expect(exitCode).toBe(0);
    expect(readJson(path.join(root, '.proofgate', 'config.json')).schemaVersion).toBe(1);
    expect(readJson(path.join(root, '.proofgate', 'decisions.json'))).toEqual({ schemaVersion: 1, decisions: [] });
    expect(fs.readFileSync(path.join(root, '.gitignore'), 'utf8')).toContain('.proofgate/cache.json');
    expect(io.stdout).toContain('detected express');
    expect(io.stdout).toContain('pg (SQL)');
  });

  it('keeps existing files unless --force is passed', async () => {
    const root = repo();
    await cli(root, ['init']);

    fs.writeFileSync(path.join(root, '.proofgate', 'config.json'), '{"schemaVersion":1,"maxFiles":10}', 'utf8');
    const second = await cli(root, ['init']);
    expect(readJson(path.join(root, '.proofgate', 'config.json')).maxFiles).toBe(10);
    expect(second.io.stdout).toContain('kept');

    await cli(root, ['init', '--force']);
    expect(readJson(path.join(root, '.proofgate', 'config.json')).maxFiles).toBe(40);
  });
});

describe('proofgate scan', () => {
  it('gates a vulnerable repository with exit code 1', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, ['scan', '--full']);

    expect(exitCode).toBe(1);
    expect(io.stdout).toContain('ProofGate gate: BLOCK');
    expect(io.stdout).toContain('CWE-89');
    expect(io.stdout).toContain('src/db.js');
  });

  it('passes a clean repository with exit code 0', async () => {
    const root = repo({ 'src/app.js': 'module.exports = {};\n' });
    const { exitCode, io } = await cli(root, ['scan']);

    expect(exitCode).toBe(0);
    expect(io.stdout).toContain('ProofGate gate: PASS');
  });

  it('prints the raw result with --json', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, ['scan', '--json']);

    expect(exitCode).toBe(1);
    const result = JSON.parse(io.stdout);
    expect(result.gateStatus).toBe('BLOCK');
    expect(result.findings.some((finding: { ruleId: string }) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('restricts the rules with --rules', async () => {
    const root = repo();
    const { io } = await cli(root, ['scan', '--json', '--rules', 'sqli']);
    const result = JSON.parse(io.stdout);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings.every((finding: { ruleId: string }) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('writes SARIF 2.1.0 with --sarif', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, ['scan', '--sarif', 'out/proofgate.sarif']);

    expect(exitCode).toBe(1);
    const sarif = readJson(path.join(root, 'out', 'proofgate.sarif'));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
    expect(io.stdout).toContain('SARIF written to');
  });

  it('prints the idempotent PR comment with --pr-comment', async () => {
    const root = repo();
    const { io } = await cli(root, ['scan', '--pr-comment']);
    expect(io.stdout.startsWith('<!-- proofgate:pr-comment -->')).toBe(true);
  });

  it('honours --fail-on', async () => {
    const root = repo();

    expect((await cli(root, ['scan', '--fail-on', 'never'])).exitCode).toBe(0);
    expect((await cli(root, ['scan', '--fail-on', 'warn'])).exitCode).toBe(1);
    expect((await cli(root, ['scan', '--fail-on', 'block'])).exitCode).toBe(1);

    const warningsOnly = repo({
      'src/app.js': [
        "const express = require('express');",
        'const app = express();',
        "app.get('/health', (req, res) => res.json({ ok: true }));",
        'module.exports = app;',
        '',
      ].join('\n'),
    });
    expect((await cli(warningsOnly, ['scan'])).exitCode).toBe(0);
  });

  it('degrades a staged scan without git instead of failing', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, ['scan', '--staged', '--json']);
    const result = JSON.parse(io.stdout);
    expect(exitCode).toBe(1);
    expect(result.mode).toBe('full');
    expect(result.warnings.join(' ')).toContain('full scan');
  });

  it('rejects an unknown command', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, ['nope']);
    expect(exitCode).not.toBe(0);
    expect(io.stderr.toLowerCase()).toContain('unknown');
  });

  it('prints help when invoked with no arguments', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, []);
    expect(exitCode).toBe(0);
    expect(io.stdout).toContain('Usage: proofgate');
  });
});

describe('proofgate decide / decisions', () => {
  async function firstSqliId(root: string): Promise<string> {
    const { io } = await cli(root, ['scan', '--json']);
    const result = JSON.parse(io.stdout);
    return result.findings.find((finding: { ruleId: string }) => finding.ruleId === 'sqli').id as string;
  }

  it('records a decision and suppresses the finding on the next scan', async () => {
    const root = repo();
    const id = await firstSqliId(root);

    const decided = await cli(root, ['decide', id, '--type', 'accepted_risk', '--rationale', 'internal admin tool']);
    expect(decided.exitCode).toBe(0);
    expect(decided.io.stdout).toContain('Recorded accepted_risk decision');

    const stored = readJson(path.join(root, '.proofgate', 'decisions.json'));
    expect(stored.decisions).toHaveLength(1);
    expect(stored.decisions[0].rationale).toBe('internal admin tool');
    expect(stored.decisions[0].decidedBy).toBe('cli');

    const after = await cli(root, ['scan', '--json']);
    const result = JSON.parse(after.io.stdout);
    const sqli = result.findings.find((finding: { ruleId: string }) => finding.ruleId === 'sqli');
    expect(sqli.gateAction).toBe('PASS');
    expect(sqli.decisionId).toBe(stored.decisions[0].id);
    expect(result.decisionSummary.suppressed).toBe(1);
    // The auth finding is untouched, so the gate still blocks.
    expect(result.gateStatus).toBe('BLOCK');
  });

  it('requires a rationale and a valid --type', async () => {
    const root = repo();
    const id = await firstSqliId(root);

    expect((await cli(root, ['decide', id])).exitCode).toBe(2);
    expect((await cli(root, ['decide', id, '--rationale', 'x', '--type', 'nope'])).exitCode).toBe(2);
    expect((await cli(root, ['decide', 'CWE-89:doesnotexist', '--rationale', 'x'])).exitCode).toBe(2);
  });

  it('accepts relative expiry and rejects nonsense', async () => {
    const root = repo();
    const id = await firstSqliId(root);

    const ok = await cli(root, ['decide', id, '--rationale', 'x', '--expires', 'in 10d']);
    expect(ok.exitCode).toBe(0);
    const stored = readJson(path.join(root, '.proofgate', 'decisions.json'));
    expect(stored.decisions[0].expiresAt).toBe('2026-06-11T00:00:00.000Z');

    const bad = await cli(root, ['decide', id, '--rationale', 'x', '--expires', 'someday']);
    expect(bad.exitCode).toBe(2);
    expect(bad.io.stderr).toContain('could not understand the expiry "someday"');
  });

  it('lists and revokes decisions', async () => {
    const root = repo();
    const id = await firstSqliId(root);
    await cli(root, ['decide', id, '--rationale', 'x']);
    const stored = readJson(path.join(root, '.proofgate', 'decisions.json'));
    const decisionId = stored.decisions[0].id as string;

    const listed = await cli(root, ['decisions', '--json']);
    expect(JSON.parse(listed.io.stdout).decisions[0].id).toBe(decisionId);

    const revoked = await cli(root, ['decisions', '--revoke', decisionId]);
    expect(revoked.exitCode).toBe(0);

    const after = await cli(root, ['scan', '--json']);
    const result = JSON.parse(after.io.stdout);
    const sqli = result.findings.find((finding: { ruleId: string }) => finding.ruleId === 'sqli');
    expect(sqli.gateAction).toBe('BLOCK');
    expect(result.decisionSummary.resurfaced).toBe(1);
  });

  it('rejects an unknown decision id on revoke', async () => {
    const root = repo();
    expect((await cli(root, ['decisions', '--revoke', 'dec_nope'])).exitCode).toBe(2);
  });
});

describe('proofgate hook', () => {
  it('installs, reports and removes the pre-commit hook', async () => {
    const root = repo();

    const status0 = await cli(root, ['hook', 'status']);
    expect(status0.io.stdout).toContain('No pre-commit hook');

    const installed = await cli(root, ['hook', 'install']);
    expect(installed.exitCode).toBe(0);
    const hookPath = path.join(root, '.git', 'hooks', 'pre-commit');
    const content = fs.readFileSync(hookPath, 'utf8');
    expect(content).toContain('# proofgate:hook');
    expect(content).toContain('scan --staged');

    const status1 = await cli(root, ['hook', 'status']);
    expect(status1.io.stdout).toContain('installed');

    // Idempotent.
    expect((await cli(root, ['hook', 'install'])).io.stdout).toContain('already installed');

    expect((await cli(root, ['hook', 'uninstall'])).exitCode).toBe(0);
    expect(fs.existsSync(hookPath)).toBe(false);
  });

  it('chains an existing foreign hook and restores it on uninstall', async () => {
    const root = repo();
    const hookPath = path.join(root, '.git', 'hooks', 'pre-commit');
    fs.mkdirSync(path.dirname(hookPath), { recursive: true });
    fs.writeFileSync(hookPath, '#!/bin/sh\necho existing hook\n', 'utf8');

    const installed = await cli(root, ['hook', 'install']);
    expect(installed.io.stdout).toContain('pre-commit.proofgate-backup');
    expect(fs.readFileSync(hookPath, 'utf8')).toContain('# proofgate:hook');
    expect(fs.readFileSync(path.join(root, '.git', 'hooks', 'pre-commit.proofgate-backup'), 'utf8')).toContain('existing hook');

    await cli(root, ['hook', 'uninstall']);
    expect(fs.readFileSync(hookPath, 'utf8')).toContain('existing hook');
  });

  it('rejects an unknown hook action', async () => {
    const root = repo();
    const { exitCode, io } = await cli(root, ['hook', 'frobnicate']);
    expect(exitCode).toBe(2);
    expect(io.stderr).toContain('install, uninstall or status');
  });
});

describe('proofgate ui', () => {
  it('serves the console on an ephemeral port and closes cleanly', async () => {
    const root = repo();
    const { exitCode, started } = await runUi(
      { io: capture(), cwd: root, now: () => FIXED_NOW, env: {} },
      { port: 0 },
    );

    expect(exitCode).toBe(0);
    const response = await fetch(`${started!.url}/api/health`);
    expect(response.ok).toBe(true);
    await started!.close();
  });

  it('reports a port that cannot be bound instead of throwing', async () => {
    const root = repo();
    const first = await runUi({ io: capture(), cwd: root, now: () => FIXED_NOW, env: {} }, { port: 0 });
    const second = await runUi({ io: capture(), cwd: root, now: () => FIXED_NOW, env: {} }, { port: first.started!.port });

    expect(second.exitCode).toBe(2);
    await first.started!.close();
  });
});

describe('proofgate pull-decisions', () => {
  it('merges decisions from a file', async () => {
    const root = repo();
    const source = path.join(root, 'shared-decisions.json');
    fs.writeFileSync(
      source,
      JSON.stringify({
        schemaVersion: 1,
        decisions: [
          {
            schemaVersion: 1,
            id: 'dec_shared_1',
            ruleCwe: 'CWE-89',
            filePath: 'src/db.js',
            symbolName: 'runQuery',
            astHash: 'whatever',
            decisionType: 'accepted_risk',
            rationale: 'shared',
            decidedBy: 'team',
            createdAt: '2026-01-01T00:00:00.000Z',
            expiresAt: null,
            status: 'active',
          },
        ],
      }),
      'utf8',
    );

    const dry = await cli(root, ['pull-decisions', '--from', source, '--dry-run']);
    expect(dry.exitCode).toBe(0);
    expect(fs.existsSync(path.join(root, '.proofgate', 'decisions.json'))).toBe(false);

    const pulled = await cli(root, ['pull-decisions', '--from', source]);
    expect(pulled.exitCode).toBe(0);
    expect(pulled.io.stdout).toContain('1 added');
    expect(readJson(path.join(root, '.proofgate', 'decisions.json')).decisions[0].id).toBe('dec_shared_1');

    // Merging again is a no-op.
    const again = await cli(root, ['pull-decisions', '--from', source]);
    expect(again.io.stdout).toContain('0 added, 0 updated');
  });

  it('fails clearly without a source and on invalid input', async () => {
    const root = repo();

    const none = await cli(root, ['pull-decisions']);
    expect(none.exitCode).toBe(2);
    expect(none.io.stderr).toContain('no decision source');

    const bad = path.join(root, 'bad.json');
    fs.writeFileSync(bad, '{not json', 'utf8');
    const invalid = await cli(root, ['pull-decisions', '--from', bad]);
    expect(invalid.exitCode).toBe(2);
    expect(invalid.io.stderr).toContain('not valid JSON');

    const missing = await cli(root, ['pull-decisions', '--from', 'nope.json']);
    expect(missing.exitCode).toBe(2);
  });
});
