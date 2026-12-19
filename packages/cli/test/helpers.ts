import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { CliIO } from '../src/io';

export interface Capture extends CliIO {
  stdout: string;
  stderr: string;
  lines(): string[];
  errorLines(): string[];
}

export function capture(): Capture {
  const out: string[] = [];
  const err: string[] = [];
  return {
    stdout: '',
    stderr: '',
    out(line: string): void {
      out.push(line);
      this.stdout = out.join('\n');
    },
    err(line: string): void {
      err.push(line);
      this.stderr = err.join('\n');
    },
    lines(): string[] {
      return out;
    },
    errorLines(): string[] {
      return err;
    },
  } as Capture;
}

export const VULNERABLE_APP: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'fixture', version: '1.0.0', dependencies: { express: '^4.19.2', pg: '^8.11.0' } }, null, 2),
  'src/app.js': [
    "const express = require('express');",
    "const { runQuery } = require('./db');",
    '',
    'const app = express();',
    '',
    "app.get('/users/:id', (req, res) => {",
    "  const sql = 'SELECT * FROM users WHERE id = ' + req.params.id;",
    '  const rows = runQuery(sql);',
    '  return res.json(rows);',
    '});',
    '',
    'module.exports = app;',
    '',
  ].join('\n'),
  'src/db.js': [
    'const db = { query(sql) { return sql; } };',
    '',
    'function runQuery(sql) {',
    '  return db.query(sql);',
    '}',
    '',
    'module.exports = { runQuery };',
    '',
  ].join('\n'),
};

export function makeRepo(files: Record<string, string> = VULNERABLE_APP): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-cli-'));
  for (const [rel, content] of Object.entries(files)) {
    const target = path.join(dir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, 'utf8');
  }
  return dir;
}

export function removeRepo(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

export const FIXED_NOW = new Date('2026-06-01T00:00:00.000Z');
