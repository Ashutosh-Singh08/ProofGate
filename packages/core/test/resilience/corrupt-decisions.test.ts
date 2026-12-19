import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeRepo } from '../../src/index';
import { collectRepos, makeRepo } from './helpers';

const repos = collectRepos();
afterEach(() => repos.cleanup());

const APP = {
  'src/app.js': [
    "const express = require('express');",
    "const { runQuery } = require('./db');",
    'const app = express();',
    "app.get('/users/:id', (req, res) => res.json(runQuery('SELECT * FROM users WHERE id = ' + req.params.id)));",
    'module.exports = app;',
    '',
  ].join('\n'),
  'src/db.js': ['const db = { query(sql) { return sql; } };', 'function runQuery(sql) { return db.query(sql); }', 'module.exports = { runQuery };', ''].join('\n'),
};

function withDecisions(root: string, content: string): void {
  fs.mkdirSync(path.join(root, '.proofgate'), { recursive: true });
  fs.writeFileSync(path.join(root, '.proofgate', 'decisions.json'), content, 'utf8');
}

describe('corrupt decision memory', () => {
  const cases: Array<[string, string]> = [
    ['truncated JSON', '{"schemaVersion":1,"decisions":['],
    ['empty file', ''],
    ['array instead of object', '[]'],
    ['unknown decision types', JSON.stringify({ schemaVersion: 1, decisions: [{ ruleCwe: 'CWE-89', decisionType: 'definitely-not-a-type' }] })],
    ['wrong schema version', JSON.stringify({ schemaVersion: 2, decisions: [] })],
  ];

  for (const [name, content] of cases) {
    it(`reports every finding when the decision file is ${name}`, () => {
      const root = repos.track(makeRepo(APP));
      const baseline = analyzeRepo({ rootDir: root, decisionsPath: null });

      withDecisions(root, content);
      const result = analyzeRepo({ rootDir: root });

      expect(result.warnings.length).toBeGreaterThan(0);
      expect(result.findings.map((finding) => finding.id).sort()).toEqual(baseline.findings.map((finding) => finding.id).sort());
      expect(result.decisionSummary).toEqual({ suppressed: 0, drifted: 0, resurfaced: 0 });
    });
  }

  it('never suppresses a finding on a read-only decision file', () => {
    const root = repos.track(makeRepo(APP));
    const baseline = analyzeRepo({ rootDir: root, decisionsPath: null });
    const finding = baseline.findings.find((candidate) => candidate.ruleId === 'sqli')!;

    const dir = path.join(root, '.proofgate');
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, 'decisions.json');
    fs.writeFileSync(
      file,
      JSON.stringify({
        schemaVersion: 1,
        decisions: [
          {
            schemaVersion: 1,
            id: 'dec_ro',
            ruleCwe: finding.cwe,
            filePath: finding.filePath,
            symbolName: finding.symbolName,
            astHash: 'a-hash-that-does-not-match',
            decisionType: 'suppress',
            rationale: 'should drift, and the write will fail',
            decidedBy: 'vitest',
            createdAt: '2026-01-01T00:00:00.000Z',
            expiresAt: null,
            status: 'active',
          },
        ],
      }),
      'utf8',
    );

    // Make the decision file read-only so the drift write cannot succeed.
    fs.chmodSync(file, 0o444);
    try {
      const result = analyzeRepo({ rootDir: root });
      const sqli = result.findings.find((candidate) => candidate.ruleId === 'sqli')!;
      expect(sqli.gateAction).toBe('BLOCK');
      expect(result.decisionSummary?.drifted).toBe(1);
    } finally {
      fs.chmodSync(file, 0o644);
    }
  });
});
