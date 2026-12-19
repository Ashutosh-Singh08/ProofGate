import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Finding, LLMProvider } from '@proofgate/types';
import { describe, expect, it } from 'vitest';
import { buildAstSlice, normalizeDiff, routePathFromId, synthesizeFix } from '../src/synth/patch-synthesizer';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'CWE-89:abcdef',
    ruleId: 'sqli',
    cwe: 'CWE-89',
    title: 'SQL injection via string concatenation',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    status: 'newly_introduced',
    filePath: 'src/app.js',
    startLine: 7,
    endLine: 8,
    symbolName: 'handler',
    astHash: 'hash',
    attackPath: [],
    evidence: ['source: req.query.id', 'sink: db.query'],
    contextTrace: [],
    gateAction: 'BLOCK',
    routeId: 'src/app.js#GET:/users/:id',
    remediation: 'Use parameterised queries.',
    ...overrides,
  };
}

function tempFile(contents: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-slice-'));
  const file = path.join(dir, 'app.js');
  fs.writeFileSync(file, contents, 'utf8');
  return dir;
}

describe('buildAstSlice', () => {
  it('reads the vulnerable region with padding and a route hint', () => {
    const source = Array.from({ length: 30 }, (_, index) => `line ${index + 1}`).join('\n');
    const root = tempFile(source);

    const slice = buildAstSlice(root, finding({ filePath: 'app.js', startLine: 15, endLine: 16 }));

    expect(slice.findingId).toBe('CWE-89:abcdef');
    expect(slice.startLine).toBe(3); // 15 - 12 padding
    expect(slice.endLine).toBe(28); // 16 + 12 padding
    expect(slice.source.split('\n')[0]).toBe('line 3');
    expect(slice.routePath).toBe('GET /users/:id');
    expect(slice.context).toContain('rule: sqli (CWE-89)');
    expect(slice.context).toContain('source: req.query.id');
  });

  it('clamps to the file bounds and omits the route when there is none', () => {
    const root = tempFile('one\ntwo\nthree\n');
    const slice = buildAstSlice(root, finding({ filePath: 'app.js', startLine: 1, endLine: 2, routeId: undefined }));

    expect(slice.startLine).toBe(1);
    expect(slice.endLine).toBe(4); // 3 lines + trailing empty line
    expect(slice.source).toContain('three');
    expect('routePath' in slice).toBe(false);
  });

  it('degrades to an empty slice when the file is gone', () => {
    const slice = buildAstSlice(path.join(os.tmpdir(), 'proofgate-missing-dir'), finding({ filePath: 'nope.js' }));
    expect(slice.source).toBe('');
    expect(slice.endLine).toBeGreaterThanOrEqual(slice.startLine);
  });
});

describe('routePathFromId', () => {
  it('turns a route id into "METHOD /path"', () => {
    expect(routePathFromId('src/routes/users.js#GET:/api/users/:id')).toBe('GET /api/users/:id');
    expect(routePathFromId('src/app.js#POST:/login')).toBe('POST /login');
    expect(routePathFromId('src/app.js#GET')).toBe('GET');
    expect(routePathFromId('src/app.js')).toBe('src/app.js');
  });
});

describe('normalizeDiff', () => {
  const patch = [
    'diff --git a/src/app.js b/src/app.js',
    '--- a/src/app.js',
    '+++ b/src/app.js',
    '@@ -1,3 +1,3 @@',
    ' const a = 1;',
    '-const b = 2;',
    '+const b = 3;',
    ' ', // context line for an empty line: a single space
    '',
  ].join('\n');

  it('keeps a trailing single-space context line intact', () => {
    // Regression: `.trim()` removed that space and git apply reported
    // "corrupt patch at line N".
    const normalized = normalizeDiff(patch);
    expect(normalized.split('\n')).toContain(' ');
    expect(normalized.endsWith('\n')).toBe(true);
    expect(normalized.startsWith('diff --git')).toBe(true);
  });

  it('unwraps fenced blocks and CRLF line endings', () => {
    const fenced = ['Here you go:', '```diff', patch, '```'].join('\r\n');
    const normalized = normalizeDiff(fenced);
    expect(normalized).toContain('@@ -1,3 +1,3 @@');
    expect(normalized).not.toContain('\r');
    expect(normalized).not.toContain('```');
  });

  it('drops leading blank lines a model may add before the header', () => {
    expect(normalizeDiff(`\n\n${patch}`).startsWith('diff --git')).toBe(true);
  });

  it('returns an empty string for empty or whitespace-only input', () => {
    expect(normalizeDiff('')).toBe('');
    expect(normalizeDiff('   \n\n  ')).toBe('');
  });
});

describe('synthesizeFix', () => {
  const slice = buildAstSlice(os.tmpdir(), finding({ filePath: 'does-not-exist.js' }));

  it('normalises the proposed diff', async () => {
    const provider: LLMProvider = {
      name: 'mock',
      async explainFinding() {
        return { explanation: '', escalateToHuman: false, confidenceNote: '' };
      },
      async synthesizeFix() {
        return { diff: '```diff\n--- a/x\n+++ b/x\n```', rationale: 'r', exploitTest: 't', confidence: 'high' };
      },
      async profileRepo() {
        return { authMiddleware: [], sanitizerCalls: [], notes: [] };
      },
    };

    const { proposal } = await synthesizeFix(provider, slice);
    expect(proposal?.diff).toBe('--- a/x\n+++ b/x\n');
  });

  it('carries retry feedback into the slice context', async () => {
    let seen = '';
    const provider: LLMProvider = {
      name: 'mock',
      async explainFinding() {
        return { explanation: '', escalateToHuman: false, confidenceNote: '' };
      },
      async synthesizeFix(input) {
        seen = input.context ?? '';
        return { diff: '', rationale: 'r', exploitTest: 't', confidence: 'low' };
      },
      async profileRepo() {
        return { authMiddleware: [], sanitizerCalls: [], notes: [] };
      },
    };

    await synthesizeFix(provider, slice, ['attempt 1: the patch did not apply']);
    expect(seen).toContain('Previous attempts failed with:');
    expect(seen).toContain('the patch did not apply');
  });

  it('returns the error instead of throwing when the provider fails', async () => {
    const provider: LLMProvider = {
      name: 'mock',
      async explainFinding() {
        return { explanation: '', escalateToHuman: false, confidenceNote: '' };
      },
      async synthesizeFix() {
        throw new Error('provider exploded');
      },
      async profileRepo() {
        return { authMiddleware: [], sanitizerCalls: [], notes: [] };
      },
    };

    const outcome = await synthesizeFix(provider, slice);
    expect(outcome.proposal).toBeUndefined();
    expect(outcome.error).toBe('provider exploded');
  });
});
