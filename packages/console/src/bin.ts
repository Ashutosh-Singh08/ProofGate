#!/usr/bin/env node
/* Entry point: `node dist/bin.js [port]` */

import path from 'node:path';
import { startConsole } from './server';

const port = Number(process.argv[2] ?? process.env.PORT ?? 4173);
const repoRoot = path.resolve(__dirname, '..', '..', '..');

startConsole({
  host: process.env.HOST ?? '127.0.0.1',
  port,
  defaultRoot: path.join(repoRoot, 'benchmarks', 'fixtures', 'express-vuln'),
  fixtures: [
    path.join(repoRoot, 'benchmarks', 'fixtures', 'express-vuln'),
    path.join(repoRoot, 'benchmarks', 'fixtures', 'next-vuln'),
    repoRoot,
  ],
})
  .then((started) => {
    process.stdout.write(`ProofGate console listening on ${started.url}\n`);
  })
  .catch((error: Error) => {
    process.stderr.write(`failed to start console: ${error.message}\n`);
    process.exitCode = 1;
  });
