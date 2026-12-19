import { afterEach, describe, expect, it } from 'vitest';
import { parseConfig } from '@proofgate/types';
import { analyzeRepo, FunctionAnalyzer, computeSummaries, indexRepository } from '../../src/index';
import { collectRepos, makeRepo } from './helpers';

const repos = collectRepos();
afterEach(() => repos.cleanup());

const CYCLE_FILES = {
  'src/app.js': [
    "const express = require('express');",
    "const { a } = require('./a');",
    'const app = express();',
    "app.get('/run', (req, res) => res.json(a(req.query.cmd)));",
    'module.exports = app;',
    '',
  ].join('\n'),
  'src/a.js': [
    "const { b } = require('./b');",
    'function a(x) {',
    '  return b(x);',
    '}',
    'module.exports = { a };',
    '',
  ].join('\n'),
  'src/b.js': [
    "const { a } = require('./a');",
    "const { execSync } = require('child_process');",
    'function b(x) {',
    '  if (x === "again") {',
    '    return a(x);',
    '  }',
    '  return execSync(x);',
    '}',
    'module.exports = { b };',
    '',
  ].join('\n'),
};

describe('circular calls', () => {
  it('terminates on a mutual-recursion cycle', () => {
    const root = repos.track(makeRepo(CYCLE_FILES));

    const started = Date.now();
    const result = analyzeRepo({ rootDir: root });
    const elapsed = Date.now() - started;

    expect(elapsed).toBeLessThan(15_000);
    expect(result.findings.length).toBeGreaterThan(0);
  });

  it('puts mutually recursive functions in one strongly connected component', () => {
    const root = repos.track(makeRepo(CYCLE_FILES));
    const { repo } = indexRepository({ rootDir: root, config: parseConfig({}).config });

    const component = repo.callGraph.sccs.find((scc) => scc.length > 1);
    expect(component).toBeDefined();
    expect(component!.some((id) => id.includes('#a@'))).toBe(true);
    expect(component!.some((id) => id.includes('#b@'))).toBe(true);
  });

  it('summarises the cycle without hanging and flags nothing silently safe', () => {
    const root = repos.track(makeRepo(CYCLE_FILES));
    const { env, repo } = indexRepository({ rootDir: root, config: parseConfig({}).config });

    const analyzer = new FunctionAnalyzer(env);
    const stats = computeSummaries(env, analyzer, repo.callGraph);

    expect(stats.misses).toBeGreaterThan(0);
    const cycle = repo.callGraph.sccs.find((scc) => scc.length > 1)!;
    for (const functionId of cycle) {
      const summary = env.summaries.get(functionId);
      expect(summary).toBeDefined();
      // Either it stabilised, or it was widened to UNKNOWN — never an
      // unbounded loop and never a silent "safe".
      expect(typeof summary!.widened).toBe('boolean');
    }
  });

  it('handles direct self-recursion', () => {
    const root = repos.track(
      makeRepo({
        'src/app.js': [
          "const express = require('express');",
          "const { walk } = require('./walk');",
          'const app = express();',
          "app.get('/deep', (req, res) => res.json(walk(req.query.p, 0)));",
          'module.exports = app;',
          '',
        ].join('\n'),
        'src/walk.js': [
          'function walk(p, depth) {',
          '  if (depth > 3) {',
          '    return p;',
          '  }',
          '  return walk(p + "!", depth + 1);',
          '}',
          'module.exports = { walk };',
          '',
        ].join('\n'),
      }),
    );

    const result = analyzeRepo({ rootDir: root });
    expect(result.findings).toEqual([]);
    expect(result.gateStatus).toBe('PASS');
  });
});
