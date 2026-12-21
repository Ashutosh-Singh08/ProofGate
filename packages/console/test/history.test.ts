import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Finding, ScanResult, Severity } from '@proofgate/types';
import { HISTORY_MAX_SCANS, createHistoryStore, diffScans, HistoryError } from '../src/history';

let base: string;

beforeEach(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-history-unit-'));
});

afterEach(() => {
  fs.rmSync(base, { recursive: true, force: true });
});

function finding(id: string, overrides: Partial<Finding> = {}): Finding {
  return {
    id,
    ruleId: 'sqli',
    cwe: 'CWE-89',
    title: `finding ${id}`,
    severity: 'HIGH' as Severity,
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    status: 'newly_introduced',
    filePath: 'src/app.js',
    startLine: 10,
    endLine: 10,
    symbolName: 'handler',
    astHash: `hash-${id}`,
    gateAction: 'BLOCK',
    evidence: [],
    remediation: 'parameterise the query',
    attackPath: [],
    ...overrides,
  } as Finding;
}

function scan(rootDir: string, findings: Finding[], overrides: Partial<ScanResult> = {}): ScanResult {
  const counts = { block: 0, warn: 0, pass: 0 };
  for (const item of findings) {
    if (item.gateAction === 'BLOCK') counts.block += 1;
    else if (item.gateAction === 'WARN') counts.warn += 1;
    else counts.pass += 1;
  }
  return {
    rootDir,
    mode: 'full',
    gateStatus: counts.block > 0 ? 'BLOCK' : counts.warn > 0 ? 'WARN' : 'PASS',
    gateReason: 'test',
    durationMs: 12,
    filesTotal: 4,
    filesRead: 4,
    routesScanned: 1,
    filesConsidered: [],
    findings,
    contextTrace: [],
    warnings: [],
    cacheHits: 0,
    cacheMisses: 0,
    counts,
    decisionSummary: { suppressed: 0, drifted: 0, resurfaced: 0 },
    ...overrides,
  } as ScanResult;
}

describe('history store', () => {
  it('saves a scan, lists it newest first, and reads it back', () => {
    const store = createHistoryStore(base);
    const first = store.save(scan('/repos/a', [finding('a')]));
    const second = store.save(scan('/repos/a', [finding('a'), finding('b')]));

    const entries = store.list();
    expect(entries.length).toBe(2);
    expect(entries[0]!.id).toBe(second.id);
    expect(entries[1]!.id).toBe(first.id);
    expect(entries[0]!.findings).toBe(2);
    expect(entries[0]!.gateStatus).toBe('BLOCK');

    const loaded = store.get(second.id);
    expect(loaded.result.findings.map((item) => item.id)).toEqual(['a', 'b']);
    expect(loaded.rootDir).toBe('/repos/a');
  });

  it('filters the list by repository', () => {
    const store = createHistoryStore(base);
    store.save(scan('/repos/a', [finding('a')]));
    store.save(scan('/repos/b', [finding('b')]));

    expect(store.list('/repos/a').length).toBe(1);
    expect(store.list('/repos/b').length).toBe(1);
    expect(store.list('/repos/c').length).toBe(0);
  });

  it('removes one scan and clears a repository', () => {
    const store = createHistoryStore(base);
    const a = store.save(scan('/repos/a', [finding('a')]));
    store.save(scan('/repos/a', [finding('b')]));
    store.save(scan('/repos/b', [finding('c')]));

    expect(store.remove(a.id)).toBe(true);
    expect(store.remove(a.id)).toBe(false);
    expect(store.list('/repos/a').length).toBe(1);

    expect(store.clear('/repos/a')).toBe(1);
    expect(store.list('/repos/a').length).toBe(0);
    expect(store.list('/repos/b').length).toBe(1);
    expect(store.clear()).toBe(1);
    expect(store.list().length).toBe(0);
  });

  it('refuses an id that is not a file name and 404s a scan that is not there', () => {
    const store = createHistoryStore(base);
    expect(() => store.get('../secrets')).toThrow(HistoryError);
    expect(() => store.get('nope')).toThrow(/no saved scan/);
    expect(() => store.remove('..')).toThrow(/not a scan id/);
  });

  it('ignores a file it cannot read', () => {
    fs.writeFileSync(path.join(base, 'broken.json'), 'not json');
    fs.writeFileSync(path.join(base, 'future.json'), JSON.stringify({ schemaVersion: 2 }));
    const store = createHistoryStore(base);
    store.save(scan('/repos/a', [finding('a')]));

    expect(store.list().length).toBe(1);
  });

  it('keeps only the most recent scans', () => {
    const store = createHistoryStore(base);
    for (let index = 0; index < HISTORY_MAX_SCANS + 5; index += 1) {
      store.save(scan('/repos/a', [finding(`f${index}`)]));
    }
    expect(store.list().length).toBe(HISTORY_MAX_SCANS);
  });
});

describe('diffScans', () => {
  it('separates new, fixed, changed and unchanged findings', () => {
    const before = scan('/repos/a', [finding('keep'), finding('gone'), finding('moved'), finding('severity')]);
    const after = scan('/repos/a', [
      finding('keep'),
      finding('moved', { startLine: 42 }),
      finding('severity', { severity: 'CRITICAL' as Severity }),
      finding('fresh'),
    ]);

    const diff = diffScans(before, after);

    expect(diff.added.map((item) => item.id)).toEqual(['fresh']);
    expect(diff.fixed.map((item) => item.id)).toEqual(['gone']);
    expect(diff.changed.map((item) => item.after.id).sort()).toEqual(['moved', 'severity']);
    expect(diff.unchanged).toBe(1);
    expect(diff.from.findings).toBe(4);
    expect(diff.to.findings).toBe(4);
    expect(diff.to.gateStatus).toBe('BLOCK');
  });

  it('says everything is unchanged for the same scan twice', () => {
    const one = scan('/repos/a', [finding('a'), finding('b')]);
    const diff = diffScans(one, scan('/repos/a', [finding('a'), finding('b')]));

    expect(diff.added).toEqual([]);
    expect(diff.fixed).toEqual([]);
    expect(diff.changed).toEqual([]);
    expect(diff.unchanged).toBe(2);
  });

  it('handles an empty scan', () => {
    const diff = diffScans(scan('/repos/a', []), scan('/repos/a', [finding('a')]));
    expect(diff.added.length).toBe(1);
    expect(diff.fixed).toEqual([]);
    expect(diff.to.gateStatus).toBe('BLOCK');
  });
});
