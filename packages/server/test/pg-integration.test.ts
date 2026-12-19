import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, Pool } from 'pg';
import { createDatabase, type Database } from '../src/db/pool';
import { appliedMigrations, ensureMonthlyPartition, runMigrations } from '../src/db/migrate';
import { createLogger } from '../src/logger';
import { createPostgresStore } from '../src/stores/postgres';
import type { Store } from '../src/stores/types';
import { makeFinding } from './helpers';
import { relayOnce } from '../src/workers/outbox-relay';

const ADMIN_URL = process.env.PROOFGATE_TEST_ADMIN_URL ?? 'postgres://proofgate:proofgate@127.0.0.1:5432/postgres';
const logger = createLogger({ level: 'silent' });

const TEST_DB = `proofgate_test_${process.pid}_${Date.now()}`;
const TEST_URL = ADMIN_URL.replace(/\/[^/]*$/, `/${TEST_DB}`);

async function probe(): Promise<boolean> {
  const client = new Client({ connectionString: ADMIN_URL, connectionTimeoutMillis: 2_000, statement_timeout: 2_000 });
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

const available = await probe();
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[pg-integration] Postgres is not reachable at ${ADMIN_URL}; the suite is skipped`);
}

describe.skipIf(!available)('Postgres integration (real server)', () => {
  let db: Database;
  let pool: Pool;
  let store: Store;
  let repoId: string;
  let userId: string;

  beforeAll(async () => {
    const admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${TEST_DB}`);
    await admin.end();

    db = createDatabase({ connectionString: TEST_URL, statementTimeoutMs: 20_000, logger });
    pool = db.pool;
    store = createPostgresStore(db);

    const first = await runMigrations(pool, { logger });
    expect(first.applied).toEqual(['001_init.sql']);

    const user = await store.users.upsertFromGithub({ githubId: 987654, username: 'pg-integration', avatarUrl: null });
    userId = user.id;
    const repo = await store.repos.upsertFromGithub({
      githubRepoId: 555_000 + (process.pid % 1000),
      fullName: 'acme/pg-integration',
      installationId: 12,
    });
    repoId = repo.id;
    await store.repos.setMember(repoId, userId, 'admin');
  }, 120_000);

  afterAll(async () => {
    if (db) await db.close();

    const admin = new Client({ connectionString: ADMIN_URL });
    await admin.connect();
    await admin.query(
      'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()',
      [TEST_DB],
    );
    await admin.query(`DROP DATABASE IF EXISTS ${TEST_DB}`);
    await admin.end();
  }, 120_000);

  it('applies the migrations and is safe to run twice', async () => {
    const applied = await appliedMigrations(pool);
    expect(applied).toContain('001_init.sql');

    const second = await runMigrations(pool, { logger });
    expect(second.applied).toEqual([]);
    expect(second.skipped).toEqual(['001_init.sql']);

    const third = await runMigrations(pool, { logger });
    expect(third.applied).toEqual([]);
  });

  it('creates the documented tables, partitions and indexes', async () => {
    const partitioned = await pool.query<{ relname: string; strategy: string }>(
      `SELECT c.relname, p.partstrat AS strategy
         FROM pg_partitioned_table p
         JOIN pg_class c ON c.oid = p.partrelid
        WHERE c.relname IN ('scans', 'findings')
        ORDER BY c.relname`,
    );
    expect(partitioned.rows.map((row) => row.relname)).toEqual(['findings', 'scans']);
    expect(partitioned.rows.every((row) => row.strategy === 'r')).toBe(true);

    const defaults = await pool.query<{ relname: string }>(
      `SELECT c.relname
         FROM pg_inherits i
         JOIN pg_class c ON c.oid = i.inhrelid
         JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname IN ('scans', 'findings') AND c.relname LIKE '%_default'
        ORDER BY c.relname`,
    );
    expect(defaults.rows.map((row) => row.relname)).toEqual(['findings_default', 'scans_default']);

    const indexes = await pool.query<{ indexname: string; indexdef: string; tablename: string }>(
      `SELECT indexname, indexdef, tablename
         FROM pg_indexes
        WHERE schemaname = 'public'
          AND indexname IN (
            'idx_scans_keyset',
            'idx_findings_scan_severity_status',
            'idx_findings_attack_path_gin',
            'idx_decisions_repo_ast_status',
            'idx_outbox_pending'
          )`,
    );

    const byName = new Map(indexes.rows.map((row) => [row.indexname, row]));

    expect(byName.get('idx_scans_keyset')?.indexdef).toContain('(repo_id, created_at DESC, id DESC)');
    expect(byName.get('idx_findings_scan_severity_status')?.indexdef).toContain('(scan_id, severity, status)');
    expect(byName.get('idx_findings_attack_path_gin')?.indexdef).toContain('USING gin (attack_path_jsonb)');
    expect(byName.get('idx_decisions_repo_ast_status')?.indexdef).toContain('(repo_id, ast_hash, status)');
    expect(byName.get('idx_outbox_pending')?.indexdef).toContain("status = 'pending'::text");
    expect(byName.get('idx_outbox_pending')?.indexdef).toContain('(next_retry_at)');
  });

  it('enforces the (repo_id, commit_sha, created_at) uniqueness of a scan', async () => {
    const createdAt = new Date('2026-07-01T10:00:00.000Z').toISOString();
    await store.scans.create({ repoId, commitSha: 'unique-sha', triggerType: 'manual', createdAt });

    await expect(
      store.scans.create({ repoId, commitSha: 'unique-sha', triggerType: 'manual', createdAt }),
    ).rejects.toThrow(/duplicate key|unique/i);
  });

  it('routes rows into monthly partitions and keeps a default partition', async () => {
    const january = await ensureMonthlyPartition(pool, 'scans', new Date('2026-01-15T00:00:00Z'), logger);
    const august = await ensureMonthlyPartition(pool, 'scans', new Date('2026-08-15T00:00:00Z'), logger);
    expect(january.name).toBe('scans_2026_01');
    expect(august.name).toBe('scans_2026_08');

    const again = await ensureMonthlyPartition(pool, 'scans', new Date('2026-01-15T00:00:00Z'), logger);
    expect(again.created).toBe(false);

    const inJanuary = await store.scans.create({
      repoId,
      commitSha: 'jan-sha',
      triggerType: 'manual',
      createdAt: '2026-01-10T00:00:00.000Z',
    });
    const inAugust = await store.scans.create({
      repoId,
      commitSha: 'aug-sha',
      triggerType: 'manual',
      createdAt: '2026-08-10T00:00:00.000Z',
    });
    const inDefault = await store.scans.create({
      repoId,
      commitSha: 'default-sha',
      triggerType: 'manual',
      createdAt: '2019-03-10T00:00:00.000Z',
    });

    const routing = await pool.query<{ id: string; partition: string }>(
      'SELECT id, tableoid::regclass::text AS partition FROM scans WHERE id = ANY($1::uuid[])',
      [[inJanuary.id, inAugust.id, inDefault.id]],
    );
    const byId = new Map(routing.rows.map((row) => [row.id, row.partition]));

    expect(byId.get(inJanuary.id)).toBe('scans_2026_01');
    expect(byId.get(inAugust.id)).toBe('scans_2026_08');
    expect(byId.get(inDefault.id)).toBe('scans_default');
  });

  it('paginates scans with a stable keyset on real data', async () => {
    const base = Date.parse('2026-09-01T00:00:00.000Z');
    const ids: string[] = [];
    for (let index = 0; index < 6; index += 1) {
      const scan = await store.scans.create({
        repoId,
        commitSha: `keyset-${index}`,
        triggerType: 'manual',
        createdAt: new Date(base + index * 1000).toISOString(),
      });
      ids.push(scan.id);
    }

    const first = await store.scans.list({ repoId, userId, limit: 2, cursor: null });
    expect(first.items).toHaveLength(2);
    expect(first.hasMore).toBe(true);

    // A newer scan arrives between the two page queries.
    const late = await store.scans.create({
      repoId,
      commitSha: 'keyset-late',
      triggerType: 'manual',
      createdAt: new Date(base + 60_000).toISOString(),
    });

    const seen = first.items.map((scan) => scan.id);
    let cursor = { createdAt: first.items.at(-1)!.createdAt, id: first.items.at(-1)!.id };
    for (;;) {
      const page = await store.scans.list({ repoId, userId, limit: 2, cursor });
      seen.push(...page.items.map((scan) => scan.id));
      if (!page.hasMore) break;
      cursor = { createdAt: page.items.at(-1)!.createdAt, id: page.items.at(-1)!.id };
    }

    // The pages reproduce exactly the database ordering (created_at DESC,
    // id DESC), without the row that appeared after the first page and without
    // any duplicate.
    const allRows = await pool.query<{ id: string }>(
      'SELECT id FROM scans WHERE repo_id = $1 ORDER BY created_at DESC, id DESC',
      [repoId],
    );
    const expected = allRows.rows.map((row) => row.id).filter((id) => id !== late.id);

    expect(seen).toEqual(expected);
    expect(new Set(seen).size).toBe(seen.length);
    expect(seen).not.toContain(late.id);
    expect(seen.slice(0, 6)).toEqual([...ids].reverse());

    // Only repositories the user belongs to are listed.
    const stranger = await store.users.upsertFromGithub({ githubId: 111_222, username: 'stranger', avatarUrl: null });
    const empty = await store.scans.list({ repoId, userId: stranger.id, limit: 10, cursor: null });
    expect(empty.items).toHaveLength(0);
  });

  it('stores findings, their JSONB attack path and the verification result', async () => {
    const scan = await store.scans.create({ repoId, commitSha: 'findings-sha', triggerType: 'manual' });
    const findings = [
      makeFinding({ id: 'CWE-89:pg0000000001' }),
      makeFinding({ id: 'CWE-78:pg0000000002', cwe: 'CWE-78', ruleId: 'cmd-exec', severity: 'HIGH', gateAction: 'WARN' }),
    ];
    await store.findings.insertMany(scan.id, repoId, findings, scan.createdAt);

    // Re-inserting the same finding for the same scan is a no-op.
    await store.findings.insertMany(scan.id, repoId, findings, scan.createdAt);

    const stored = await store.findings.listByScan(scan.id);
    expect(stored).toHaveLength(2);
    expect(stored[0]?.attackPath).toHaveLength(2);
    expect(stored[0]?.cvssScore).toBe(9.8);

    const gin = await pool.query<{ id: string }>(
      "SELECT id FROM findings WHERE attack_path_jsonb @> '[{\"kind\":\"sink\"}]'::jsonb AND scan_id = $1",
      [scan.id],
    );
    expect(gin.rows.map((row) => row.id).sort()).toEqual(['CWE-78:pg0000000002', 'CWE-89:pg0000000001']);

    const updated = await store.findings.setVerification('CWE-89:pg0000000001', {
      status: 'VERIFIED',
      patchDiff: '--- a\n+++ b\n',
    });
    expect(updated?.verificationStatus).toBe('VERIFIED');

    const fetched = await store.findings.get('CWE-89:pg0000000001');
    expect(fetched?.patchDiff).toBe('--- a\n+++ b\n');
  });

  it('persists decision memory and filters by status', async () => {
    const decision = await store.decisions.create(
      repoId,
      {
        ruleCwe: 'CWE-89',
        filePath: 'src/orders.ts',
        symbolName: 'GET /api/orders/:id',
        astHash: 'b'.repeat(64),
        decisionType: 'accepted_risk',
        rationale: 'internal only',
        expiresAt: null,
      },
      'pg-integration',
    );

    expect((await store.decisions.list(repoId, 'active')).some((row) => row.id === decision.id)).toBe(true);

    await store.decisions.updateStatus(decision.id, 'suspended_drift', 'code structure changed');
    const drifted = await store.decisions.get(decision.id);
    expect(drifted?.status).toBe('suspended_drift');
    expect(drifted?.driftReason).toBe('code structure changed');
    expect((await store.decisions.list(repoId, 'active')).some((row) => row.id === decision.id)).toBe(false);
  });

  it('aggregates trends in SQL with the same numbers as the contract', async () => {
    const day = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    let index = 0;
    for (const [gate, duration] of [
      ['BLOCK', 100],
      ['WARN', 200],
      ['PASS', 300],
      ['BLOCK', 400],
    ] as const) {
      const scan = await store.scans.create({
        repoId,
        commitSha: `trends-${index}`,
        triggerType: 'manual',
        createdAt: day,
      });
      await store.findings.insertMany(
        scan.id,
        repoId,
        [makeFinding({ id: `CWE-89:trend${index}`, cwe: 'CWE-89' }), ...(index === 0 ? [] : [])],
        scan.createdAt,
      );
      await store.scans.complete(scan.id, {
        gateStatus: gate,
        gateReason: 'seeded',
        mode: 'range',
        durationMs: duration,
        filesTotal: 10,
        filesRead: 10,
        routesScanned: 3,
        countBlock: gate === 'BLOCK' ? 1 : 0,
        countWarn: gate === 'WARN' ? 1 : 0,
        countPass: 0,
        warnings: [],
      });
      index += 1;
    }

    const trends = await store.trends.get(repoId, 30);

    const dayRow = trends.scansPerDay.find((row) => row.day === day.slice(0, 10));
    expect(dayRow).toBeDefined();
    expect(dayRow).toMatchObject({ block: 2, warn: 1, pass: 1 });

    // percentile_cont(0.5) = 250, percentile_cont(0.95) = 385 over 100..400.
    expect(trends.latency).toEqual({ p50: 250, p95: 385, count: 4 });
    expect(trends.cweDistribution.some((entry) => entry.cwe === 'CWE-89' && entry.count >= 4)).toBe(true);
    expect(typeof trends.verification.passRate).toBe('number');
  });

  it('claims outbox events with FOR UPDATE SKIP LOCKED so two relays never collide', async () => {
    const ids: number[] = [];
    for (let index = 0; index < 4; index += 1) {
      ids.push(await store.outbox.enqueue({ aggregateId: `scan-${index}`, eventType: 'check_run', payload: { index } }));
    }

    const clientA = await pool.connect();
    const clientB = await pool.connect();
    try {
      await clientA.query('BEGIN');
      await clientB.query('BEGIN');

      const rowsA = await clientA.query<{ id: string }>(
        "SELECT id FROM outbox_events WHERE status = 'pending' ORDER BY id FOR UPDATE SKIP LOCKED",
      );
      const rowsB = await clientB.query<{ id: string }>(
        "SELECT id FROM outbox_events WHERE status = 'pending' ORDER BY id FOR UPDATE SKIP LOCKED",
      );

      const lockedByA = new Set(rowsA.rows.map((row) => Number(row.id)));
      const lockedByB = new Set(rowsB.rows.map((row) => Number(row.id)));

      expect(lockedByA.size).toBeGreaterThan(0);
      for (const id of lockedByA) expect(lockedByB.has(id)).toBe(false);

      await clientA.query('ROLLBACK');
      await clientB.query('ROLLBACK');
    } finally {
      clientA.release();
      clientB.release();
    }

    // The relay itself delivers every event exactly once.
    const delivered: number[] = [];
    const [first, second] = await Promise.all([
      relayOnce({
        store,
        logger,
        batchSize: 10,
        dispatch: async (event) => {
          delivered.push(event.id);
          await new Promise((resolve) => setTimeout(resolve, 5));
        },
      }),
      relayOnce({
        store,
        logger,
        batchSize: 10,
        dispatch: async (event) => {
          delivered.push(event.id);
          await new Promise((resolve) => setTimeout(resolve, 5));
        },
      }),
    ]);

    expect(first.claimed + second.claimed).toBe(ids.length);
    expect(delivered.sort((a, b) => a - b)).toEqual([...ids].sort((a, b) => a - b));

    for (const id of ids) {
      const event = await store.outbox.get(id);
      expect(event?.status).toBe('done');
    }
  });

  it('retries with backoff and finally marks an event dead', async () => {
    const id = await store.outbox.enqueue({ aggregateId: 'scan-dead', eventType: 'pr_comment', payload: {} });

    const failing = {
      store,
      logger,
      batchSize: 10,
      maxAttempts: 2,
      baseBackoffMs: 1,
      maxBackoffMs: 5,
      dispatch: async () => {
        throw new Error('github is unreachable');
      },
    };

    const first = await relayOnce(failing);
    expect(first.retried).toBe(1);

    const pending = await store.outbox.get(id);
    expect(pending?.status).toBe('pending');
    expect(pending?.attempts).toBe(1);
    expect(pending?.lastError).toContain('github is unreachable');
    expect(new Date(pending!.nextRetryAt).getTime()).toBeGreaterThan(Date.now() - 1_000);

    // Make the retry due without waiting for the backoff.
    await pool.query("UPDATE outbox_events SET next_retry_at = now() - interval '1 second' WHERE id = $1", [id]);

    const second = await relayOnce(failing);
    expect(second.dead).toBe(1);

    const dead = await store.outbox.get(id);
    expect(dead?.status).toBe('dead');
    expect(dead?.attempts).toBe(2);

    expect(await store.outbox.countPending()).toBeGreaterThanOrEqual(0);
  });

  it('reclaims an event left `processing` by a crashed relay', async () => {
    const id = await store.outbox.enqueue({ aggregateId: 'scan-stuck', eventType: 'check_run', payload: {} });

    await store.outbox.claim(1, { lockTimeoutMs: 60_000 });
    expect((await store.outbox.get(id))?.status).toBe('processing');

    const stale = await pool.query(
      "UPDATE outbox_events SET updated_at = now() - interval '10 minutes' WHERE id = $1",
      [id],
    );
    expect(stale.rowCount).toBe(1);

    const summary = await relayOnce({ store, logger, batchSize: 10, lockTimeoutMs: 60_000, dispatch: async () => undefined });
    expect(summary.claimed).toBe(1);
    expect((await store.outbox.get(id))?.status).toBe('done');
  });
});
