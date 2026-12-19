import fs from 'node:fs';
import path from 'node:path';
import { analyze } from '@proofgate/core';
import type { AdvisoryResult, Finding, FixProposal, LLMProvider, RepoConfigSuggestion, SandboxRunner } from '@proofgate/types';
import { afterEach, describe, expect, it } from 'vitest';
import { DisabledProvider } from '../src/ai/llm-provider';
import { fingerprint, verifyFinding } from '../src/verify-loop';
import {
  commitAll,
  DB_MODULE,
  EXPLOIT_TEST,
  EXPRESS_PACKAGE,
  FIXED_APP,
  git,
  INEFFECTIVE_DB,
  INFRA_TEST_SCRIPT,
  makeRepo,
  PACKAGE_JSON,
  removeRepo,
  VACUOUS_EXPLOIT_TEST,
  VULNERABLE_APP,
} from './helpers';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

/** A committed, self-contained vulnerable repository. */
function repo(extra: Record<string, string> = {}): string {
  const dir = makeRepo({ ...EXPRESS_PACKAGE, 'src/app.js': VULNERABLE_APP, 'src/db.js': DB_MODULE, ...extra });
  dirs.push(dir);
  return dir;
}

/** Produce a real unified diff by temporarily editing the working tree. */
function diffOf(dir: string, rel: string, content: string): string {
  const target = path.join(dir, ...rel.split('/'));
  const original = fs.readFileSync(target, 'utf8');
  fs.writeFileSync(target, content, 'utf8');
  const diff = git(dir, ['diff', '--', rel]);
  fs.writeFileSync(target, original, 'utf8');
  return diff;
}

function sqliFinding(root: string): Finding {
  const scan = analyze({ rootDir: root, mode: 'full', cacheDir: null, decisionsPath: null });
  const finding = scan.findings.find((candidate) => candidate.ruleId === 'sqli');
  if (!finding) throw new Error('fixture produced no sqli finding');
  return finding;
}

interface MockProvider {
  provider: LLMProvider;
  calls(): number;
}

function mockProvider(proposal: FixProposal | ((attempt: number) => FixProposal)): MockProvider {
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

function goodProposal(diff: string, exploitTest: string = EXPLOIT_TEST): FixProposal {
  return { diff, rationale: 'parameterise the query', exploitTest, confidence: 'high' };
}

function unavailableSandbox(): SandboxRunner {
  return {
    kind: 'worktree',
    async available() {
      return { ok: false, reason: 'git is not installed in this test' };
    },
    async prepare() {
      throw new Error('unavailable');
    },
    async exec() {
      throw new Error('unavailable');
    },
    async destroy() {
      /* nothing */
    },
  };
}

function stepLog(result: { logs: Array<{ step: string; ok: boolean }> }, step: string) {
  return result.logs.find((entry) => entry.step === step);
}

function expectCleanRoot(root: string): void {
  expect(git(root, ['status', '--porcelain']).trim()).toBe('');
  expect(git(root, ['worktree', 'list']).split('\n').filter(Boolean)).toHaveLength(1);
}

describe('verifyFinding', () => {
  it('verifies a fix that fails before and passes after the patch', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const diff = diffOf(root, 'src/app.js', FIXED_APP);
    const { provider, calls } = mockProvider(goodProposal(diff));

    const result = await verifyFinding({
      rootDir: root,
      finding,
      provider,
      linkNodeModules: false,
      timeoutMs: 60_000,
    });

    expect(result.status).toBe('VERIFIED');
    expect(result.attempts).toBe(1);
    expect(calls()).toBe(1);
    expect(result.patchDiff).toContain('src/app.js');
    expect(result.exploitTestSource).toBe(EXPLOIT_TEST);
    expect(stepLog(result, 'exploit-before')!.ok).toBe(true); // it FAILED, which is what we need
    expect(stepLog(result, 'exploit-after')!.ok).toBe(true);
    expect(stepLog(result, 'rescan')!.ok).toBe(true);
    expect(stepLog(result, 'cleanup')!.ok).toBe(true);
    expect(result.summary).toContain('exploit test failed before the patch');
    expectCleanRoot(root);
  }, 120_000);

  it('reports FAILED_TO_REPRODUCE when the exploit test passes on the unpatched code', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const diff = diffOf(root, 'src/app.js', FIXED_APP);
    const { provider } = mockProvider(goodProposal(diff, VACUOUS_EXPLOIT_TEST));

    const result = await verifyFinding({ rootDir: root, finding, provider, linkNodeModules: false, timeoutMs: 60_000 });

    expect(result.status).toBe('FAILED_TO_REPRODUCE');
    expect(result.summary).toContain('not reproduced');
    expect(stepLog(result, 'exploit-before')!.ok).toBe(false);
    expectCleanRoot(root);
  }, 120_000);

  it('rejects a patch that cannot be applied, after the retry budget', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const { provider, calls } = mockProvider(goodProposal('--- a/src/app.js\n+++ b/src/app.js\n@@ -1,1 +1,1 @@\n-nope\n+yep\n'));

    const result = await verifyFinding({ rootDir: root, finding, provider, linkNodeModules: false, timeoutMs: 60_000 });

    expect(result.status).toBe('REJECTED');
    expect(result.attempts).toBe(3);
    expect(calls()).toBe(3);
    expect(result.patchDiff).toBe('');
    expect(result.summary).toContain('did not apply');
    expectCleanRoot(root);
  }, 120_000);

  it('rejects a patch that leaves the vulnerability in place', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const diff = diffOf(root, 'src/db.js', INEFFECTIVE_DB);
    const { provider, calls } = mockProvider(goodProposal(diff));

    const result = await verifyFinding({ rootDir: root, finding, provider, linkNodeModules: false, timeoutMs: 60_000 });

    expect(result.status).toBe('REJECTED');
    expect(result.attempts).toBe(3);
    expect(calls()).toBe(3);
    expect(stepLog(result, 'rescan')!.ok).toBe(false);
    expect(result.summary).toContain('still reports the finding');
    expectCleanRoot(root);
  }, 120_000);

  it('uses the weaker label when the repository tests cannot run', async () => {
    const root = repo({
      'package.json': JSON.stringify({ name: 'fixture', version: '1.0.0', private: true, scripts: { test: 'node scripts/db-test.js' } }, null, 2),
      'scripts/db-test.js': INFRA_TEST_SCRIPT,
    });

    const finding = sqliFinding(root);
    const diff = diffOf(root, 'src/app.js', FIXED_APP);
    const { provider } = mockProvider(goodProposal(diff));

    const result = await verifyFinding({ rootDir: root, finding, provider, linkNodeModules: false, timeoutMs: 60_000 });

    expect(result.status).toBe('TYPE_AND_RESCAN_VERIFIED');
    expect(result.summary).toContain('weaker label');
    expect(stepLog(result, 'exploit-after')!.ok).toBe(true);
    expect(stepLog(result, 'tests')!.ok).toBe(false);
    expectCleanRoot(root);
  }, 120_000);

  it('skips honestly when no provider can synthesise a patch', async () => {
    const root = repo();
    const finding = sqliFinding(root);

    const result = await verifyFinding({
      rootDir: root,
      finding,
      provider: new DisabledProvider(),
      linkNodeModules: false,
      timeoutMs: 60_000,
    });

    expect(result.status).toBe('SKIPPED');
    expect(result.summary).toContain('No patch was synthesised');
    expectCleanRoot(root);
  }, 120_000);

  it('skips when no sandbox is available', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const { provider } = mockProvider(goodProposal(''));

    const result = await verifyFinding({ rootDir: root, finding, provider, sandbox: unavailableSandbox() });

    expect(result.status).toBe('SKIPPED');
    expect(result.summary).toContain('No sandbox available');
    expect(result.logs).toEqual([]);
  });

  it('reports FAILED_TO_REPRODUCE when the finding is not in the sandbox baseline', async () => {
    const root = repo();
    const finding: Finding = {
      ...sqliFinding(root),
      id: 'CWE-918:nonexistent',
      ruleId: 'ssrf',
      cwe: 'CWE-918',
      filePath: 'src/does-not-exist.js',
      symbolName: 'nothing',
    };

    const { provider, calls } = mockProvider(goodProposal(''));
    const result = await verifyFinding({ rootDir: root, finding, provider, linkNodeModules: false, timeoutMs: 60_000 });

    expect(result.status).toBe('FAILED_TO_REPRODUCE');
    expect(calls()).toBe(0);
    expect(result.summary).toContain('does not reproduce');
    expectCleanRoot(root);
  }, 120_000);

  it('keeps the finding fingerprint stable across line movement', () => {
    const before = { ruleId: 'sqli', filePath: 'src/db.js', symbolName: 'runQuery' } as Finding;
    const after = { ...before } as Finding;
    expect(fingerprint(before)).toBe(fingerprint(after));
    expect(fingerprint(before)).toBe('sqli|src/db.js|runQuery');
  });
});

describe('package sanity', () => {
  it('exposes a default-disabled provider and a real exploit fixture', () => {
    expect(new DisabledProvider().name).toBe('disabled');
    expect(EXPLOIT_TEST).toContain("test('attacker input must not reach the SQL string'");
    expect(PACKAGE_JSON).toContain('"name": "fixture"');
  });
});
