import { afterEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { PR_COMMENT_MARKER } from '@proofgate/core';
import {
  addMember,
  authHeaders,
  createRepo,
  createTestServer,
  createUser,
  makeFinding,
  type TestContext,
} from './helpers';
import { compareKeyset } from '../src/util/cursor';
import { scanChannel } from '../src/redis/types';

interface ScanFixture {
  scanId: string;
  repoId: string;
}

async function seedScan(
  ctx: TestContext,
  repoId: string,
  options: { createdAt?: string; commitSha?: string; findings?: number; complete?: boolean } = {},
): Promise<ScanFixture> {
  const scan = await ctx.store.scans.create({
    repoId,
    prNumber: 42,
    commitSha: options.commitSha ?? `sha-${Math.random().toString(36).slice(2)}`,
    baseSha: 'base-sha',
    headRef: 'feature/x',
    baseRef: 'main',
    triggerType: 'pull_request',
    ...(options.createdAt ? { createdAt: options.createdAt } : {}),
  });

  const findings = Array.from({ length: options.findings ?? 0 }, (_value, index) =>
    makeFinding({ id: `CWE-89:bbbbbbbbbbb${index}`, startLine: 10 + index }),
  );

  if (findings.length > 0) {
    await ctx.store.findings.insertMany(scan.id, repoId, findings, scan.createdAt);
  }

  if (options.complete !== false) {
    await ctx.store.scans.complete(scan.id, {
      gateStatus: findings.length > 0 ? 'BLOCK' : 'PASS',
      gateReason: findings.length > 0 ? `${findings.length} blocking finding(s)` : 'no findings',
      mode: 'range',
      durationMs: 310,
      filesTotal: 18,
      filesRead: 18,
      routesScanned: 9,
      countBlock: findings.length,
      countWarn: 0,
      countPass: 0,
      warnings: ['example warning'],
    });
  }

  return { scanId: scan.id, repoId };
}

describe('scan routes', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  it('paginates scans with a stable keyset and returns the documented summary shape', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');

    const base = Date.parse('2026-06-01T10:00:00.000Z');
    const createdIds: string[] = [];
    for (let index = 0; index < 5; index += 1) {
      const scan = await seedScan(ctx, repo.id, {
        createdAt: new Date(base + index * 1000).toISOString(),
        commitSha: `sha-${index}`,
      });
      createdIds.push(scan.scanId);
    }

    const first = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans?repoId=${repo.id}&limit=2`,
      headers: authHeaders(user),
    });
    expect(first.statusCode).toBe(200);
    const page1 = first.json();
    expect(page1.items).toHaveLength(2);
    expect(page1.nextCursor).toBeTypeOf('string');

    // A new scan appears between the two page requests; it must not shift or
    // duplicate the rows already returned.
    const late = await seedScan(ctx, repo.id, {
      createdAt: new Date(base + 60_000).toISOString(),
      commitSha: 'sha-late',
    });

    const seen: string[] = page1.items.map((item: { id: string }) => item.id);
    let cursor: string | null = page1.nextCursor;
    while (cursor) {
      const page = await ctx.app.inject({
        method: 'GET',
        url: `/api/scans?repoId=${repo.id}&limit=2&cursor=${encodeURIComponent(cursor)}`,
        headers: authHeaders(user),
      });
      expect(page.statusCode).toBe(200);
      const body = page.json();
      seen.push(...body.items.map((item: { id: string }) => item.id));
      cursor = body.nextCursor;
    }

    expect(seen).toHaveLength(5);
    expect(new Set(seen).size).toBe(5);
    expect(seen).not.toContain(late.scanId);
    expect(new Set(seen)).toEqual(new Set(createdIds));

    const records = await Promise.all(seen.map((id) => ctx.store.scans.get(id)));
    for (let index = 1; index < records.length; index += 1) {
      const previous = records[index - 1]!;
      const current = records[index]!;
      expect(compareKeyset({ createdAt: previous.createdAt, id: previous.id }, { createdAt: current.createdAt, id: current.id })).toBeLessThan(0);
    }

    expect(Object.keys(page1.items[0]).sort()).toEqual([
      'commitSha',
      'countBlock',
      'countWarn',
      'createdAt',
      'durationMs',
      'filesRead',
      'gateStatus',
      'id',
      'prNumber',
      'repoId',
      'triggerType',
    ]);
    expect(page1.items[0].gateStatus).toBe('PASS');
  });

  it('requires membership when repoId is given and returns 404/403 otherwise', async () => {
    ctx = await createTestServer();
    const member = await createUser(ctx, 'alice');
    const stranger = await createUser(ctx, 'mallory');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, member.id, 'viewer');
    await seedScan(ctx, repo.id);

    const forbidden = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans?repoId=${repo.id}`,
      headers: authHeaders(stranger),
    });
    expect(forbidden.statusCode).toBe(403);

    const unknown = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans?repoId=${randomUUID()}`,
      headers: authHeaders(member),
    });
    expect(unknown.statusCode).toBe(404);

    const invalid = await ctx.app.inject({
      method: 'GET',
      url: '/api/scans?repoId=not-a-uuid',
      headers: authHeaders(member),
    });
    expect(invalid.statusCode).toBe(400);
    expect(invalid.json().error.code).toBe('validation');
  });

  it('lists scans across every repository the caller can read when repoId is omitted', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const other = await createUser(ctx, 'bob');
    const repoA = await createRepo(ctx, { fullName: 'acme/a' });
    const repoB = await createRepo(ctx, { fullName: 'acme/b' });
    const repoC = await createRepo(ctx, { fullName: 'acme/c' });
    await addMember(ctx, repoA.id, user.id, 'viewer');
    await addMember(ctx, repoB.id, user.id, 'admin');
    await addMember(ctx, repoC.id, other.id, 'admin');

    await seedScan(ctx, repoA.id);
    await seedScan(ctx, repoB.id);
    await seedScan(ctx, repoC.id);

    const response = await ctx.app.inject({ method: 'GET', url: '/api/scans', headers: authHeaders(user) });
    expect(response.statusCode).toBe(200);
    const repoIds = new Set(response.json().items.map((item: { repoId: string }) => item.repoId));
    expect(repoIds).toEqual(new Set([repoA.id, repoB.id]));
  });

  it('returns a scan with its findings and warnings', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');

    const scan = await seedScan(ctx, repo.id, { findings: 2 });

    const response = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${scan.scanId}`,
      headers: authHeaders(user),
    });

    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.scan.id).toBe(scan.scanId);
    expect(body.scan.countBlock).toBe(2);
    expect(body.warnings).toEqual(['example warning']);
    expect(body.findings).toHaveLength(2);

    const finding = body.findings[0];
    expect(finding.id).toMatch(/^CWE-89:/);
    expect(finding.ruleId).toBe('sqli');
    expect(finding.attackPath).toHaveLength(2);
    expect(finding.verificationStatus).toBeNull();
    expect(finding.patchDiff).toBeNull();
  });

  it('answers 404 for an unknown scan and 403 for a non-member', async () => {
    ctx = await createTestServer();
    const member = await createUser(ctx, 'alice');
    const stranger = await createUser(ctx, 'mallory');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, member.id, 'viewer');
    const scan = await seedScan(ctx, repo.id);

    const unknown = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${randomUUID()}`,
      headers: authHeaders(member),
    });
    expect(unknown.statusCode).toBe(404);

    const malformed = await ctx.app.inject({
      method: 'GET',
      url: '/api/scans/123',
      headers: authHeaders(member),
    });
    expect(malformed.statusCode).toBe(404);

    const forbidden = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${scan.scanId}`,
      headers: authHeaders(stranger),
    });
    expect(forbidden.statusCode).toBe(403);
  });

  it('renders SARIF 2.1.0 and an idempotent PR comment', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');
    const scan = await seedScan(ctx, repo.id, { findings: 2 });

    const sarif = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${scan.scanId}/sarif`,
      headers: authHeaders(user),
    });
    expect(sarif.statusCode).toBe(200);
    expect(sarif.headers['content-type']).toContain('application/json');

    const document = JSON.parse(sarif.body);
    expect(document.version).toBe('2.1.0');
    expect(document.runs).toHaveLength(1);
    expect(document.runs[0].tool.driver.name).toBe('ProofGate');
    expect(document.runs[0].results).toHaveLength(2);
    expect(document.runs[0].results[0].partialFingerprints.proofgateFindingId).toMatch(/^CWE-89:/);

    const comment = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${scan.scanId}/comment`,
      headers: authHeaders(user),
    });
    expect(comment.statusCode).toBe(200);
    expect(comment.headers['content-type']).toContain('text/markdown');
    expect(comment.body.startsWith(PR_COMMENT_MARKER)).toBe(true);
    expect(comment.body).toContain('acme/api');

    const again = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${scan.scanId}/comment`,
      headers: authHeaders(user),
    });
    expect(again.body).toBe(comment.body);
  });

  it('queues a manual scan for reviewers and admins only', async () => {
    ctx = await createTestServer();
    const viewer = await createUser(ctx, 'viewer');
    const reviewer = await createUser(ctx, 'reviewer');
    const repo = await createRepo(ctx, { fullName: 'acme/api', installationId: 77 });
    await addMember(ctx, repo.id, viewer.id, 'viewer');
    await addMember(ctx, repo.id, reviewer.id, 'reviewer');

    const payload = { repoId: repo.id, commitSha: 'manual-sha', baseSha: 'base', headRef: 'HEAD', baseRef: 'main' };

    const forbidden = await ctx.app.inject({
      method: 'POST',
      url: '/api/scans',
      headers: authHeaders(viewer),
      payload,
    });
    expect(forbidden.statusCode).toBe(403);
    expect(ctx.queues.scanJobs).toHaveLength(0);

    const accepted = await ctx.app.inject({
      method: 'POST',
      url: '/api/scans',
      headers: authHeaders(reviewer),
      payload: { ...payload, prNumber: 12 },
    });
    expect(accepted.statusCode).toBe(202);
    const body = accepted.json();
    expect(body.status).toBe('queued');
    expect(body.scanId).toBeTypeOf('string');

    expect(ctx.queues.scanJobs).toHaveLength(1);
    expect(ctx.queues.scanJobs[0]).toMatchObject({
      scanId: body.scanId,
      repoId: repo.id,
      repoFullName: 'acme/api',
      installationId: 77,
      prNumber: 12,
      commitSha: 'manual-sha',
      triggerType: 'manual',
    });

    const stored = await ctx.store.scans.get(body.scanId);
    expect(stored?.status).toBe('queued');
    expect(stored?.triggerType).toBe('manual');
  });

  it('validates the manual scan body', async () => {
    ctx = await createTestServer();
    const reviewer = await createUser(ctx, 'reviewer');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, reviewer.id, 'reviewer');

    const missingRepo = await ctx.app.inject({
      method: 'POST',
      url: '/api/scans',
      headers: authHeaders(reviewer),
      payload: { commitSha: 'abc' },
    });
    expect(missingRepo.statusCode).toBe(400);
    expect(missingRepo.json().error.code).toBe('validation');

    const unknownKey = await ctx.app.inject({
      method: 'POST',
      url: '/api/scans',
      headers: authHeaders(reviewer),
      payload: { repoId: repo.id, verdict: 'PASS' },
    });
    expect(unknownKey.statusCode).toBe(400);

    const badRepoId = await ctx.app.inject({
      method: 'POST',
      url: '/api/scans',
      headers: authHeaders(reviewer),
      payload: { repoId: 'nope' },
    });
    expect(badRepoId.statusCode).toBe(400);
  });

  it('streams SSE progress events and closes on done', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');
    const scan = await seedScan(ctx, repo.id, { complete: false });

    const channel = scanChannel(scan.scanId);
    await ctx.redis.events.publish(channel, {
      scanId: scan.scanId,
      phase: 'queued',
      progress: 0,
      message: 'scan queued',
      ts: new Date().toISOString(),
    });
    await ctx.redis.events.publish(channel, {
      scanId: scan.scanId,
      phase: 'scanning',
      progress: 40,
      message: 'indexed 12 files',
      ts: new Date().toISOString(),
    });
    await ctx.redis.events.publish(channel, {
      scanId: scan.scanId,
      phase: 'done',
      progress: 100,
      message: 'BLOCK: 2 finding(s)',
      ts: new Date().toISOString(),
    });

    const response = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${scan.scanId}/events`,
      headers: authHeaders(user),
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('text/event-stream');

    const events = response.body
      .split('\n\n')
      .map((chunk) => chunk.trim())
      .filter((chunk) => chunk.startsWith('data:'))
      .map((chunk) => JSON.parse(chunk.slice('data:'.length).trim()));

    expect(events.map((event) => event.phase)).toEqual(['queued', 'scanning', 'done']);
    expect(events[1]).toMatchObject({ scanId: scan.scanId, progress: 40, message: 'indexed 12 files' });
    expect(typeof events[0].ts).toBe('string');
  });

  it('emits a done event immediately for a scan that already finished', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');
    const scan = await seedScan(ctx, repo.id, { findings: 1 });

    const response = await ctx.app.inject({
      method: 'GET',
      url: `/api/scans/${scan.scanId}/events`,
      headers: authHeaders(user),
    });

    expect(response.statusCode).toBe(200);
    const events = response.body
      .split('\n\n')
      .filter((chunk) => chunk.trim().startsWith('data:'))
      .map((chunk) => JSON.parse(chunk.trim().slice('data:'.length).trim()));

    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ scanId: scan.scanId, phase: 'done', progress: 100 });
  });

  it('requires authentication for the SSE stream', async () => {
    ctx = await createTestServer();
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    const scan = await seedScan(ctx, repo.id);

    const response = await ctx.app.inject({ method: 'GET', url: `/api/scans/${scan.scanId}/events` });
    expect(response.statusCode).toBe(401);
  });
});
