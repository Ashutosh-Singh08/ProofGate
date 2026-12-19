import { afterEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { addMember, authHeaders, createRepo, createTestServer, createUser, makeFinding, type TestContext } from './helpers';

describe('trends route', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  it('returns the documented trends shape', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');

    const dayOne = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();
    const dayTwo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

    const plans = [
      { createdAt: dayOne, gate: 'BLOCK' as const, durationMs: 100, findings: ['CWE-89', 'CWE-89'] },
      { createdAt: dayOne, gate: 'WARN' as const, durationMs: 200, findings: ['CWE-78'] },
      { createdAt: dayTwo, gate: 'PASS' as const, durationMs: 300, findings: [] },
      { createdAt: dayTwo, gate: 'BLOCK' as const, durationMs: 400, findings: ['CWE-89', 'CWE-918'] },
    ];

    for (const plan of plans) {
      const scan = await ctx.store.scans.create({
        repoId: repo.id,
        prNumber: 1,
        commitSha: `sha-${Math.random().toString(36).slice(2)}`,
        triggerType: 'pull_request',
        createdAt: plan.createdAt,
      });
      const findings = plan.findings.map((cwe, index) => makeFinding({ id: `${cwe}:${index}${scan.id.slice(0, 4)}`, cwe }));
      await ctx.store.findings.insertMany(scan.id, repo.id, findings, scan.createdAt);
      await ctx.store.scans.complete(scan.id, {
        gateStatus: plan.gate,
        gateReason: 'seeded',
        mode: 'range',
        durationMs: plan.durationMs,
        filesTotal: 10,
        filesRead: 10,
        routesScanned: 4,
        countBlock: plan.gate === 'BLOCK' ? 1 : 0,
        countWarn: plan.gate === 'WARN' ? 1 : 0,
        countPass: 0,
        warnings: [],
      });
    }

    // Verification outcomes on individual findings.
    const scans = await ctx.store.scans.list({ repoId: repo.id, userId: user.id, limit: 100, cursor: null });
    const allFindings = [];
    for (const scan of scans.items) {
      allFindings.push(...(await ctx.store.findings.listByScan(scan.id)));
    }
    expect(allFindings.length).toBe(5);

    await ctx.store.findings.setVerification(allFindings[0]!.id, { status: 'VERIFIED', patchDiff: 'diff' });
    await ctx.store.findings.setVerification(allFindings[1]!.id, { status: 'REJECTED', patchDiff: null });
    await ctx.store.findings.setVerification(allFindings[2]!.id, { status: 'FAILED_TO_REPRODUCE', patchDiff: null });
    await ctx.store.findings.setVerification(allFindings[3]!.id, { status: 'TYPE_AND_RESCAN_VERIFIED', patchDiff: 'diff' });

    const response = await ctx.app.inject({
      method: 'GET',
      url: `/api/trends?repoId=${repo.id}&days=30`,
      headers: authHeaders(user),
    });

    expect(response.statusCode).toBe(200);
    const body = response.json();

    expect(Object.keys(body).sort()).toEqual(['cweDistribution', 'latency', 'scansPerDay', 'verification']);

    expect(body.scansPerDay).toHaveLength(2);
    expect(body.scansPerDay[0]).toEqual({ day: dayOne.slice(0, 10), block: 1, warn: 1, pass: 0 });
    expect(body.scansPerDay[1]).toEqual({ day: dayTwo.slice(0, 10), block: 1, warn: 0, pass: 1 });

    // durations 100, 200, 300, 400 -> percentile_cont(0.5) = 250, (0.95) = 385
    expect(body.latency).toEqual({ p50: 250, p95: 385, count: 4 });

    expect(body.cweDistribution[0]).toEqual({ cwe: 'CWE-89', count: 3 });
    expect(body.cweDistribution.map((entry: { cwe: string }) => entry.cwe).sort()).toEqual(['CWE-78', 'CWE-89', 'CWE-918']);

    expect(body.verification).toEqual({
      verified: 1,
      typeAndRescan: 1,
      rejected: 1,
      failedToReproduce: 1,
      passRate: 0.5,
    });
  });

  it('returns an empty but well-formed document when nothing has been scanned', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');

    const response = await ctx.app.inject({
      method: 'GET',
      url: `/api/trends?repoId=${repo.id}`,
      headers: authHeaders(user),
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      scansPerDay: [],
      latency: { p50: 0, p95: 0, count: 0 },
      cweDistribution: [],
      verification: { verified: 0, typeAndRescan: 0, rejected: 0, failedToReproduce: 0, passRate: 0 },
    });
  });

  it('validates the query and enforces membership', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const stranger = await createUser(ctx, 'mallory');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');

    const missing = await ctx.app.inject({ method: 'GET', url: '/api/trends', headers: authHeaders(user) });
    expect(missing.statusCode).toBe(400);
    expect(missing.json().error.code).toBe('validation');

    const badDays = await ctx.app.inject({
      method: 'GET',
      url: `/api/trends?repoId=${repo.id}&days=0`,
      headers: authHeaders(user),
    });
    expect(badDays.statusCode).toBe(400);

    const unknown = await ctx.app.inject({
      method: 'GET',
      url: `/api/trends?repoId=${randomUUID()}`,
      headers: authHeaders(user),
    });
    expect(unknown.statusCode).toBe(404);

    const forbidden = await ctx.app.inject({
      method: 'GET',
      url: `/api/trends?repoId=${repo.id}`,
      headers: authHeaders(stranger),
    });
    expect(forbidden.statusCode).toBe(403);

    const anonymous = await ctx.app.inject({ method: 'GET', url: `/api/trends?repoId=${repo.id}` });
    expect(anonymous.statusCode).toBe(401);
  });
});
