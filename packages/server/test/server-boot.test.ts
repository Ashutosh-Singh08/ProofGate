import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from 'pg';
import Redis from 'ioredis';

const ADMIN_URL = process.env.PROOFGATE_TEST_ADMIN_URL ?? 'postgres://proofgate:proofgate@127.0.0.1:5432/postgres';
const REDIS_URL = process.env.PROOFGATE_TEST_REDIS_URL ?? 'redis://127.0.0.1:6379';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, '..', 'dist', 'bin.js');

const TEST_DB = `proofgate_boot_${process.pid}_${Date.now()}`;
const TEST_URL = ADMIN_URL.replace(/\/[^/]*$/, `/${TEST_DB}`);
const IS_WINDOWS = process.platform === 'win32';

async function probePostgres(): Promise<boolean> {
  const client = new Client({ connectionString: ADMIN_URL, connectionTimeoutMillis: 2_000 });
  try {
    await client.connect();
    await client.query('SELECT 1');
    return true;
  } catch {
    return false;
  } finally {
    await client.end().catch(() => undefined);
  }
}

async function probeRedis(): Promise<boolean> {
  const client = new Redis(REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1, connectTimeout: 2_000 });
  try {
    await client.connect();
    return (await client.ping()) === 'PONG';
  } catch {
    return false;
  } finally {
    client.disconnect();
  }
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      server.close(() => (port > 0 ? resolve(port) : reject(new Error('could not reserve a port'))));
    });
  });
}

const skipReasons: string[] = [];
if (!existsSync(BIN)) skipReasons.push(`the built entrypoint is missing (${BIN}); run \`tsc -b tsconfig.json\` first`);
if (!(await probePostgres())) skipReasons.push(`Postgres is not reachable at ${ADMIN_URL}`);
if (!(await probeRedis())) skipReasons.push(`Redis is not reachable at ${REDIS_URL}`);

const available = skipReasons.length === 0;
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[server-boot] suite skipped: ${skipReasons.join('; ')}`);
}

interface RunResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  output: string;
}

/** Spawn `dist/bin.js` and resolve when it exits, collecting its output. */
function runBin(args: string[], env: NodeJS.ProcessEnv): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let output = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      output += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      output += chunk.toString('utf8');
    });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal, output }));
  });
}

describe.skipIf(!available)('proofgate-server boot (real Postgres and Redis)', () => {
  let children: ChildProcess[] = [];

  beforeAll(async () => {
    const admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${TEST_DB}`);
    await admin.end();
  }, 60_000);

  afterAll(async () => {
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }

    const admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(
      'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()',
      [TEST_DB],
    );
    await admin.query(`DROP DATABASE IF EXISTS ${TEST_DB}`);
    await admin.end();
  }, 60_000);

  it('applies the migrations through the CLI entrypoint and is idempotent', async () => {
    const env = { DATABASE_URL: TEST_URL, REDIS_URL, LOG_LEVEL: 'warn' };

    const first = await runBin(['--migrate-only'], env);
    expect(first.code, first.output).toBe(0);

    const second = await runBin(['--migrate-only'], env);
    expect(second.code, second.output).toBe(0);

    const client = new Client({ connectionString: TEST_URL });
    await client.connect();
    try {
      const applied = await client.query<{ filename: string }>('SELECT filename FROM schema_migrations ORDER BY filename');
      expect(applied.rows.map((row) => row.filename)).toEqual(['001_init.sql']);

      const tables = await client.query<{ tablename: string }>(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
      );
      const names = tables.rows.map((row) => row.tablename);
      for (const expected of [
        'users',
        'repositories',
        'repo_members',
        'scans',
        'findings',
        'decisions',
        'outbox_events',
        'verifications',
      ]) {
        expect(names).toContain(expected);
      }
    } finally {
      await client.end();
    }
  }, 120_000);

  it('boots over HTTP, answers health and metrics, then stops on SIGTERM', async () => {
    const port = await freePort();
    const child = spawn(process.execPath, [BIN], {
      env: {
        ...process.env,
        DATABASE_URL: TEST_URL,
        REDIS_URL,
        HOST: '127.0.0.1',
        PORT: String(port),
        JWT_SECRET: 'boot-test-secret-0123456789abcdef',
        GITHUB_WEBHOOK_SECRET: 'boot-webhook-secret',
        // The workers are not started: this suite must not consume from the
        // shared `pr-scan` queue of the Redis instance it borrows.
        RUN_WORKERS: 'false',
        // `info`, not `warn`: the graceful-shutdown line this test looks for is
        // an info log, so a quieter level would hide the very thing it checks.
        LOG_LEVEL: 'info',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    children.push(child);

    let output = '';
    child.stdout?.on('data', (chunk: Buffer) => {
      output += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      output += chunk.toString('utf8');
    });

    let exited = false;
    const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
      child.once('close', (code, signal) => {
        exited = true;
        resolve({ code, signal });
      });
    });

    const base = `http://127.0.0.1:${port}`;
    let health: { ok: boolean; db: string; redis: string; version: string } | undefined;
    const deadline = Date.now() + 45_000;
    while (Date.now() < deadline && !health) {
      if (exited) throw new Error(`the server exited before answering:\n${output}`);
      try {
        const response = await fetch(`${base}/api/health`);
        if (response.ok) health = (await response.json()) as typeof health;
        else await new Promise((resolve) => setTimeout(resolve, 150));
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 150));
      }
    }

    expect(health, `the server never became healthy:\n${output}`).toBeDefined();
    expect(health).toEqual({ ok: true, db: 'up', redis: 'up', version: '0.1.0' });

    const metrics = await fetch(`${base}/metrics`);
    expect(metrics.status).toBe(200);
    expect(await metrics.text()).toContain('proofgate_scans_total');

    // An API route still enforces authentication through the real stack.
    const repos = await fetch(`${base}/api/repos`);
    expect(repos.status).toBe(401);

    child.kill('SIGTERM');
    const result = await Promise.race([
      exit,
      new Promise<'timeout'>((resolve) => setTimeout(() => resolve('timeout'), 15_000)),
    ]);
    expect(result, `the server did not stop after SIGTERM:\n${output}`).not.toBe('timeout');

    if (IS_WINDOWS) {
      // Windows cannot deliver a real SIGTERM to another process: Node kills
      // the child outright, so only "it stopped" can be asserted here.
      expect(exited).toBe(true);
    } else {
      expect(result).toEqual({ code: 0, signal: null });
      expect(output).toContain('shutdown complete');
    }
  }, 180_000);
});
