#!/usr/bin/env node
/* Entry point: `node dist/bin.js [port]` */

import os from 'node:os';
import path from 'node:path';
import { startConsole } from './server';

const port = Number(process.argv[2] ?? process.env.PORT ?? 4173);
const repoRoot = path.resolve(__dirname, '..', '..', '..');

/**
 * `PROOFGATE_CONSOLE_HOSTED=1` runs the console on a public server instead of
 * the visitor's machine: the routes that read this machine's disk are off, a
 * visitor can only reach what they uploaded or asked to clone, saved scans are
 * kept per session, and every route but the page itself needs an access token.
 */
const hosted = ['1', 'true'].includes((process.env.PROOFGATE_CONSOLE_HOSTED ?? '').trim().toLowerCase());
const token = process.env.PROOFGATE_CONSOLE_TOKEN ?? '';

if (hosted && token.trim().length === 0) {
  process.stderr.write(
    'hosted mode needs PROOFGATE_CONSOLE_TOKEN: without it anyone could use this server to scan and store code\n',
  );
  process.exit(1);
}

/** A positive number from the environment, or the default when it is absent or unusable. */
function numberFromEnv(name: string, fallback: number): number {
  const raw = (process.env[name] ?? '').trim();
  if (raw.length === 0) return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0) {
    process.stderr.write(`${name} must be a number — using ${fallback}\n`);
    return fallback;
  }
  return value;
}

const HOSTED_DEFAULTS = {
  maxConcurrentScans: 1,
  scansPerHour: 30,
  rootRetentionMs: 6 * 60 * 60_000,
  sessionTtlMs: 24 * 60 * 60_000,
  sweepIntervalMs: 5 * 60_000,
};

startConsole({
  host: process.env.HOST ?? (hosted ? '0.0.0.0' : '127.0.0.1'),
  port,
  hosted,
  token: hosted ? token : undefined,
  // Hosted mode keeps one store per session under this directory.
  historyBaseDir: process.env.PROOFGATE_CONSOLE_SCANS_DIR ?? path.join(os.tmpdir(), 'proofgate-console-scans'),
  ...(hosted
    ? {
        maxConcurrentScans: Math.max(
          1,
          Math.floor(numberFromEnv('PROOFGATE_CONSOLE_MAX_CONCURRENT_SCANS', HOSTED_DEFAULTS.maxConcurrentScans)),
        ),
        scansPerHour: Math.max(
          1,
          Math.floor(numberFromEnv('PROOFGATE_CONSOLE_SCANS_PER_HOUR', HOSTED_DEFAULTS.scansPerHour)),
        ),
        rootRetentionMs:
          numberFromEnv('PROOFGATE_CONSOLE_RETENTION_HOURS', HOSTED_DEFAULTS.rootRetentionMs / 3_600_000) * 3_600_000,
        sessionTtlMs:
          numberFromEnv('PROOFGATE_CONSOLE_SESSION_HOURS', HOSTED_DEFAULTS.sessionTtlMs / 3_600_000) * 3_600_000,
        sweepIntervalMs:
          numberFromEnv('PROOFGATE_CONSOLE_SWEEP_MINUTES', HOSTED_DEFAULTS.sweepIntervalMs / 60_000) * 60_000,
      }
    : {
        defaultRoot: path.join(repoRoot, 'benchmarks', 'fixtures', 'express-vuln'),
        fixtures: [
          path.join(repoRoot, 'benchmarks', 'fixtures', 'express-vuln'),
          path.join(repoRoot, 'benchmarks', 'fixtures', 'next-vuln'),
          repoRoot,
        ],
      }),
})
  .then((started) => {
    process.stdout.write(`ProofGate console listening on ${started.url}${hosted ? ' (hosted)' : ''}\n`);
  })
  .catch((error: Error) => {
    process.stderr.write(`failed to start console: ${error.message}\n`);
    process.exitCode = 1;
  });
