import { afterEach, describe, expect, it } from 'vitest';
import { analyzeRepo } from '../../src/index';
import { collectRepos, makeRepo, writeFiles } from './helpers';

const repos = collectRepos();
afterEach(() => repos.cleanup());

describe('pathological input', () => {
  it('skips a source file larger than the 500 KB cap and keeps going', () => {
    const root = repos.track(
      makeRepo({
        'src/app.js': [
          "const express = require('express');",
          "const { runQuery } = require('./db');",
          'const app = express();',
          "app.get('/users/:id', (req, res) => res.json(runQuery('SELECT * FROM users WHERE id = ' + req.params.id)));",
          'module.exports = app;',
          '',
        ].join('\n'),
        'src/db.js': ['const db = { query(sql) { return sql; } };', 'function runQuery(sql) { return db.query(sql); }', 'module.exports = { runQuery };', ''].join('\n'),
      }),
    );

    const huge = `// ${'x'.repeat(600 * 1024)}\nmodule.exports = {};\n`;
    writeFiles(root, { 'src/huge.js': huge });

    const result = analyzeRepo({ rootDir: root });
    expect(result.filesConsidered).not.toContain('src/huge.js');
    expect(result.findings.some((finding) => finding.ruleId === 'sqli')).toBe(true);
  });

  it('survives deeply nested expressions', () => {
    const depth = 250;
    const nested = `${'('.repeat(depth)}req.query.q${')'.repeat(depth)}`;
    const root = repos.track(
      makeRepo({
        'src/app.js': [
          "const express = require('express');",
          'const db = { query(sql) { return sql; } };',
          'const app = express();',
          `app.get('/n', (req, res) => res.json(db.query('SELECT ' + ${nested})));`,
          'module.exports = app;',
          '',
        ].join('\n'),
      }),
    );

    const result = analyzeRepo({ rootDir: root });
    expect(result.routesScanned).toBe(1);
  });

  it('survives a file with a very large number of functions', () => {
    const functions = Array.from({ length: 800 }, (_unused, index) => `function f${index}(x) { return x + ${index}; }`).join('\n');
    const root = repos.track(
      makeRepo({
        'src/many.js': `${functions}\nmodule.exports = { ${Array.from({ length: 800 }, (_unused, index) => `f${index}`).join(', ')} };\n`,
      }),
    );

    const started = Date.now();
    const result = analyzeRepo({ rootDir: root });
    expect(Date.now() - started).toBeLessThan(20_000);
    expect(result.filesTotal).toBe(1);
  });

  it('survives a very long single line', () => {
    const root = repos.track(
      makeRepo({
        'src/long.js': `const data = [${Array.from({ length: 20_000 }, (_unused, index) => index).join(',')}];\nmodule.exports = { data };\n`,
      }),
    );
    expect(analyzeRepo({ rootDir: root }).findings).toEqual([]);
  });

  it('ignores files inside dependency and build directories', () => {
    const root = repos.track(
      makeRepo({
        'node_modules/pkg/index.js': "const db = { query(s) { return s; } }; db.query('x' + process.argv[2]);\n",
        'dist/out.js': "const db = { query(s) { return s; } }; db.query('x' + process.argv[2]);\n",
        'src/app.js': 'module.exports = {};\n',
      }),
    );

    const result = analyzeRepo({ rootDir: root });
    expect(result.filesConsidered).toEqual(['src/app.js']);
  });
});
