import { afterEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import {
  addMember,
  authHeaders,
  createRepo,
  createTestServer,
  createUser,
  makeFinding,
  type TestContext,
} from './helpers';
import { verificationChannel } from '../src/redis/types';

async function seed(ctx: TestContext, repoId: string): Promise<{ scanId: string; findingId: string }> {
  const scan = await ctx.store.scans.create({
    repoId,
    prNumber: 3,
    commitSha: 'sha-verify',
    baseSha: 'base',
    headRef: 'feature',
    baseRef: 'main',
    triggerType: 'pull_request',
  });
  const finding = makeFinding({ id: 'CWE-89:cccccccccccc' });
  await ctx.store.findings.insertMany(scan.id, repoId, [finding], scan.createdAt);
  await ctx.store.scans.complete(scan.id, {
    gateStatus: 'BLOCK',
    gateReason: '1 blocking finding(s)',
    mode: 'range',
    durationMs: 120,
    filesTotal: 4,
    filesRead: 4,
    routesScanned: 2,
    countBlock: 1,
    countWarn: 0,
    countPass: 0,
    warnings: [],
  });
  return { scanId: scan.id, findingId: finding.id };
}

describe('verification routes', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  it('enqueues a verification job for reviewers and returns the documented body', async () => {
    ctx = await createTestServer();
    const reviewer = await createUser(ctx, 'reviewer');
    const repo = await createRepo(ctx, { fullName: 'acme/api', installationId: 11 });
    await addMember(ctx, repo.id, reviewer.id, 'reviewer');
    const { scanId, findingId } = await seed(ctx, repo.id);

    const response = await ctx.app.inject({
      method: 'POST',
      url: `/api/findings/${encodeURIComponent(findingId)}/verify`,
      headers: authHeaders(reviewer),
    });

    expect(response.statusCode).toBe(202);
    const body = response.json();
    expect(body).toEqual({ jobId: expect.any(String), status: 'queued' });

    expect(ctx.queues.verifyJobs).toHaveLength(1);
    expect(ctx.queues.verifyJobs[0]).toMatchObject({
      jobId: body.jobId,
      scanId,
      findingId,
      repoId: repo.id,
      repoFullName: 'acme/api',
      installationId: 11,
      commitSha: 'sha-verify',
    });

    const stored = await ctx.store.verifications.get(body.jobId);
    expect(stored?.status).toBe('queued');
    expect(stored?.findingId).toBe(findingId);
  });

  it('requires the reviewer role and answers 404 for an unknown finding', async () => {
    ctx = await createTestServer();
    const viewer = await createUser(ctx, 'viewer');
    const reviewer = await createUser(ctx, 'reviewer');
    const stranger = await createUser(ctx, 'stranger');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, viewer.id, 'viewer');
    await addMember(ctx, repo.id, reviewer.id, 'reviewer');
    const { findingId } = await seed(ctx, repo.id);

    const forbidden = await ctx.app.inject({
      method: 'POST',
      url: `/api/findings/${encodeURIComponent(findingId)}/verify`,
      headers: authHeaders(viewer),
    });
    expect(forbidden.statusCode).toBe(403);

    const notAMember = await ctx.app.inject({
      method: 'POST',
      url: `/api/findings/${encodeURIComponent(findingId)}/verify`,
      headers: authHeaders(stranger),
    });
    expect(notAMember.statusCode).toBe(403);

    const unknown = await ctx.app.inject({
      method: 'POST',
      url: '/api/findings/CWE-89:doesnotexist/verify',
      headers: authHeaders(reviewer),
    });
    expect(unknown.statusCode).toBe(404);

    const anonymous = await ctx.app.inject({
      method: 'POST',
      url: `/api/findings/${encodeURIComponent(findingId)}/verify`,
    });
    expect(anonymous.statusCode).toBe(401);
  });

  it('returns the verification state and the step log', async () => {
    ctx = await createTestServer();
    const viewer = await createUser(ctx, 'viewer');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, viewer.id, 'viewer');
    const { scanId, findingId } = await seed(ctx, repo.id);

    const jobId = randomUUID();
    await ctx.store.verifications.create({ jobId, scanId, findingId, repoId: repo.id });

    const queued = await ctx.app.inject({ method: 'GET', url: `/api/verifications/${jobId}`, headers: authHeaders(viewer) });
    expect(queued.statusCode).toBe(200);
    expect(queued.json()).toEqual({
      jobId,
      scanId,
      findingId,
      status: 'queued',
      attempts: 0,
      summary: null,
      logs: [],
    });

    await ctx.store.verifications.update(jobId, {
      status: 'VERIFIED',
      attempts: 2,
      summary: 'the exploit test failed before the patch and passes after it',
      patchDiff: '--- a/x\n+++ b/x\n',
      exploitTest: 'test("exploit", () => {});',
      logs: [{ step: 'exploit-before', ok: true, output: 'failed as expected', durationMs: 12 }],
    });

    const finished = await ctx.app.inject({ method: 'GET', url: `/api/verifications/${jobId}`, headers: authHeaders(viewer) });
    expect(finished.statusCode).toBe(200);
    const body = finished.json();
    expect(body.status).toBe('VERIFIED');
    expect(body.attempts).toBe(2);
    expect(body.logs).toHaveLength(1);
    expect(body.patchDiff).toContain('+++ b/x');
    expect(body.exploitTest).toContain('exploit');

    const unknown = await ctx.app.inject({
      method: 'GET',
      url: `/api/verifications/${randomUUID()}`,
      headers: authHeaders(viewer),
    });
    expect(unknown.statusCode).toBe(404);

    const malformed = await ctx.app.inject({ method: 'GET', url: '/api/verifications/abc', headers: authHeaders(viewer) });
    expect(malformed.statusCode).toBe(404);
  });

  it('hides verifications from non-members', async () => {
    ctx = await createTestServer();
    const member = await createUser(ctx, 'member');
    const stranger = await createUser(ctx, 'stranger');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, member.id, 'viewer');
    const { scanId, findingId } = await seed(ctx, repo.id);

    const jobId = randomUUID();
    await ctx.store.verifications.create({ jobId, scanId, findingId, repoId: repo.id });

    const response = await ctx.app.inject({
      method: 'GET',
      url: `/api/verifications/${jobId}`,
      headers: authHeaders(stranger),
    });
    expect(response.statusCode).toBe(403);
  });

  it('streams the verification phases over SSE', async () => {
    ctx = await createTestServer();
    const viewer = await createUser(ctx, 'viewer');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, viewer.id, 'viewer');
    const { scanId, findingId } = await seed(ctx, repo.id);

    const jobId = randomUUID();
    await ctx.store.verifications.create({ jobId, scanId, findingId, repoId: repo.id });

    const channel = verificationChannel(jobId);
    for (const [phase, progress] of [
      ['queued', 0],
      ['exploit', 30],
      ['patch', 60],
      ['verify', 85],
      ['done', 100],
    ] as const) {
      await ctx.redis.events.publish(channel, {
        scanId,
        findingId,
        phase,
        progress,
        message: `${phase} phase`,
        ts: new Date().toISOString(),
      });
    }

    const response = await ctx.app.inject({
      method: 'GET',
      url: `/api/verifications/${jobId}/events`,
      headers: authHeaders(viewer),
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('text/event-stream');

    const events = response.body
      .split('\n\n')
      .filter((chunk) => chunk.trim().startsWith('data:'))
      .map((chunk) => JSON.parse(chunk.trim().slice('data:'.length).trim()));

    expect(events.map((event) => event.phase)).toEqual(['queued', 'exploit', 'patch', 'verify', 'done']);
    expect(events[2]).toMatchObject({ findingId, progress: 60 });
  });
});
