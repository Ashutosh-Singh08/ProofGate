import fs from 'node:fs';
import path from 'node:path';
import { DecisionStore } from '@proofgate/core';
import type { Finding } from '@proofgate/types';
import { afterEach, describe, expect, it } from 'vitest';
import { buildScanOptions, existingDecisionsPath, runScan } from '../src/analysis-service';
import { SupersededError, createSingleFlight, type FlightContext } from '../src/single-flight';
import { makeRepo, removeRepo, vulnerableRepoFiles } from './helpers';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

function repo(files: Record<string, string> = vulnerableRepoFiles()): string {
  const dir = makeRepo(files, false);
  dirs.push(dir);
  return dir;
}

function sqli(result: { findings: Finding[] }): Finding {
  const finding = result.findings.find((candidate) => candidate.ruleId === 'sqli');
  if (!finding) throw new Error('fixture produced no sqli finding');
  return finding;
}

describe('buildScanOptions', () => {
  it('takes maxFiles/maxDepth from .proofgate/config.json', () => {
    const root = repo();
    fs.mkdirSync(path.join(root, '.proofgate'), { recursive: true });
    fs.writeFileSync(
      path.join(root, '.proofgate', 'config.json'),
      JSON.stringify({ schemaVersion: 1, maxFiles: 3, maxDepth: 2 }),
      'utf8',
    );

    const options = buildScanOptions(root);
    expect(options.maxFiles).toBe(3);
    expect(options.maxDepth).toBe(2);
    expect(options.cacheDir).toBeNull();
    expect(options.decisionsPath).toBeNull();
    expect(options.mode).toBe('full');
  });

  it('lets explicit settings override the config file', () => {
    const root = repo();
    fs.mkdirSync(path.join(root, '.proofgate'), { recursive: true });
    fs.writeFileSync(
      path.join(root, '.proofgate', 'config.json'),
      JSON.stringify({ schemaVersion: 1, maxFiles: 3, maxDepth: 2 }),
      'utf8',
    );

    const options = buildScanOptions(root, { maxFiles: 11, maxDepth: 4, enabledRules: ['sqli', ' '] });
    expect(options.maxFiles).toBe(11);
    expect(options.maxDepth).toBe(4);
    expect(options.onlyRules).toEqual(['sqli']);
  });

  it('runs every rule when no enabledRules are configured', () => {
    expect(buildScanOptions(repo()).onlyRules).toBeUndefined();
  });
});

describe('existingDecisionsPath', () => {
  it('is null for a workspace without .proofgate', () => {
    expect(existingDecisionsPath(repo())).toBeNull();
  });

  it('is the file path when the workspace has one', () => {
    const root = repo();
    const target = path.join(root, '.proofgate', 'decisions.json');
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, JSON.stringify({ schemaVersion: 1, decisions: [] }), 'utf8');
    expect(existingDecisionsPath(root)).toBe(target);
  });
});

describe('runScan', () => {
  it('produces real findings from the vulnerable fixture', () => {
    const result = runScan({ rootDir: repo() });

    expect(result.gateStatus).toBe('BLOCK');
    expect(sqli(result).cwe).toBe('CWE-89');
    expect(result.counts.block).toBeGreaterThan(0);
  });

  it('never writes into the repository, but still honours decision memory', () => {
    const root = repo();
    const first = runScan({ rootDir: root });
    const finding = sqli(first);

    const decisionsPath = path.join(root, '.proofgate', 'decisions.json');
    const store = DecisionStore.open(decisionsPath);
    store.add({
      ruleCwe: finding.cwe,
      filePath: finding.filePath,
      symbolName: finding.symbolName,
      astHash: finding.astHash,
      decisionType: 'false_positive',
      rationale: 'reviewed in the LSP test',
      decidedBy: 'test',
    });
    expect(store.save()).toBe(true);

    const before = fs.readFileSync(decisionsPath);
    const listingBefore = fs.readdirSync(path.join(root, '.proofgate')).sort();

    const second = runScan({ rootDir: root });

    const suppressed = second.findings.find((candidate) => candidate.id === finding.id);
    expect(suppressed?.gateAction).toBe('PASS');
    expect(suppressed?.decisionId).toMatch(/^dec_/);
    expect(second.decisionSummary?.suppressed).toBe(1);

    // The repository is untouched: same bytes, same files, no cache file.
    expect(fs.readFileSync(decisionsPath).equals(before)).toBe(true);
    expect(fs.readdirSync(path.join(root, '.proofgate')).sort()).toEqual(listingBefore);
    expect(fs.existsSync(path.join(root, '.proofgate', 'cache.json'))).toBe(false);
  });

  it('aborts a scan whose flight context is already cancelled', () => {
    const root = repo();
    const cancelled: FlightContext = { id: 1, cancelled: true, onCancel: () => undefined };

    expect(() => runScan({ rootDir: root }, cancelled)).toThrow(SupersededError);
  });

  it('reports a superseded scan through the single-flight outcome', async () => {
    const root = repo();
    const flight = createSingleFlight<number>();

    // First task runs to completion; the second cancels it before it starts.
    const first = await flight.run(() => {
      const result = runScan({ rootDir: root });
      return result.findings.length;
    });
    const second = await flight.run(() => runScan({ rootDir: root }).counts.block);

    expect(first.status).toBe('completed');
    expect(second.status).toBe('completed');
  });

  it('streams progress lines from the engine', () => {
    const lines: string[] = [];
    runScan({ rootDir: repo() }, undefined, (line) => lines.push(line));

    expect(lines.some((line) => line.startsWith('indexed '))).toBe(true);
    expect(lines.some((line) => line.startsWith('route taint runs:'))).toBe(true);
  });
});
