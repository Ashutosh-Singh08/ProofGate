import { afterEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { addMember, authHeaders, createRepo, createTestServer, createUser, type TestContext } from './helpers';

describe('decision memory routes', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  async function setup(): Promise<{ repo: { id: string }; admin: Awaited<ReturnType<typeof createUser>>; reviewer: Awaited<ReturnType<typeof createUser>>; viewer: Awaited<ReturnType<typeof createUser>> }> {
    const admin = await createUser(ctx, 'admin');
    const reviewer = await createUser(ctx, 'reviewer');
    const viewer = await createUser(ctx, 'viewer');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, admin.id, 'admin');
    await addMember(ctx, repo.id, reviewer.id, 'reviewer');
    await addMember(ctx, repo.id, viewer.id, 'viewer');
    return { repo, admin, reviewer, viewer };
  }

  it('runs the full lifecycle: create -> active -> revoked', async () => {
    ctx = await createTestServer();
    const { repo, reviewer } = await setup();

    const created = await ctx.app.inject({
      method: 'POST',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(reviewer),
      payload: {
        ruleCwe: 'CWE-89',
        filePath: 'src/routes/orders.ts',
        symbolName: 'GET /api/orders/:id',
        astHash: 'c'.repeat(64),
        decisionType: 'accepted_risk',
        rationale: 'internal-only endpoint behind mTLS',
        expiresAt: '2027-01-01T00:00:00.000Z',
      },
    });

    expect(created.statusCode).toBe(201);
    const decision = created.json();
    expect(decision).toMatchObject({
      schemaVersion: 1,
      ruleCwe: 'CWE-89',
      filePath: 'src/routes/orders.ts',
      symbolName: 'GET /api/orders/:id',
      astHash: 'c'.repeat(64),
      decisionType: 'accepted_risk',
      rationale: 'internal-only endpoint behind mTLS',
      decidedBy: 'reviewer',
      expiresAt: '2027-01-01T00:00:00.000Z',
      status: 'active',
    });
    expect(decision.id).toBeTypeOf('string');
    expect(decision.createdAt).toBeTypeOf('string');
    expect(decision).not.toHaveProperty('repoId');

    const active = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}/decisions?status=active`,
      headers: authHeaders(reviewer),
    });
    expect(active.statusCode).toBe(200);
    expect(active.json().items).toHaveLength(1);

    const revoked = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/decisions/${decision.id}`,
      headers: authHeaders(reviewer),
      payload: { status: 'revoked' },
    });
    expect(revoked.statusCode).toBe(200);
    expect(revoked.json().status).toBe('revoked');

    const stillActive = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}/decisions?status=active`,
      headers: authHeaders(reviewer),
    });
    expect(stillActive.json().items).toHaveLength(0);

    const revokedList = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}/decisions?status=revoked`,
      headers: authHeaders(reviewer),
    });
    expect(revokedList.json().items).toHaveLength(1);

    const all = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(reviewer),
    });
    expect(all.json().items).toHaveLength(1);

    // Re-activating is allowed as well.
    const reactivated = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/decisions/${decision.id}`,
      headers: authHeaders(reviewer),
      payload: { status: 'active' },
    });
    expect(reactivated.json().status).toBe('active');
  });

  it('enforces RBAC: viewers may read but not write', async () => {
    ctx = await createTestServer();
    const { repo, viewer, reviewer } = await setup();

    const payload = {
      ruleCwe: 'CWE-78',
      filePath: 'src/run.ts',
      symbolName: 'runReport',
      astHash: 'd'.repeat(64),
      decisionType: 'false_positive',
      rationale: 'input is a static allow-list',
    };

    const read = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(viewer),
    });
    expect(read.statusCode).toBe(200);

    const write = await ctx.app.inject({
      method: 'POST',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(viewer),
      payload,
    });
    expect(write.statusCode).toBe(403);
    expect(write.json().error.code).toBe('forbidden');

    const created = await ctx.app.inject({
      method: 'POST',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(reviewer),
      payload,
    });
    expect(created.statusCode).toBe(201);

    const patched = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/decisions/${created.json().id}`,
      headers: authHeaders(viewer),
      payload: { status: 'revoked' },
    });
    expect(patched.statusCode).toBe(403);
  });

  it('returns 404 for unknown repositories and decisions and 403 for non-members', async () => {
    ctx = await createTestServer();
    const stranger = await createUser(ctx, 'mallory');
    const { repo, reviewer } = await setup();

    const created = await ctx.app.inject({
      method: 'POST',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(reviewer),
      payload: {
        ruleCwe: 'CWE-22',
        filePath: 'src/files.ts',
        symbolName: 'readFile',
        astHash: 'e'.repeat(64),
        decisionType: 'suppress',
        rationale: 'path is validated upstream',
      },
    });
    const decisionId = created.json().id as string;

    const unknownRepo = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${randomUUID()}/decisions`,
      headers: authHeaders(reviewer),
    });
    expect(unknownRepo.statusCode).toBe(404);

    const unknownDecision = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/decisions/${randomUUID()}`,
      headers: authHeaders(reviewer),
      payload: { status: 'revoked' },
    });
    expect(unknownDecision.statusCode).toBe(404);

    const notAMember = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(stranger),
    });
    expect(notAMember.statusCode).toBe(403);

    const patchNotAMember = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/decisions/${decisionId}`,
      headers: authHeaders(stranger),
      payload: { status: 'revoked' },
    });
    expect(patchNotAMember.statusCode).toBe(403);
  });

  it('validates body and query', async () => {
    ctx = await createTestServer();
    const { repo, reviewer } = await setup();

    const noRationale = await ctx.app.inject({
      method: 'POST',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(reviewer),
      payload: {
        ruleCwe: 'CWE-89',
        filePath: 'src/a.ts',
        symbolName: 'handler',
        astHash: 'f'.repeat(64),
        decisionType: 'suppress',
      },
    });
    expect(noRationale.statusCode).toBe(400);
    expect(noRationale.json().error.code).toBe('validation');

    const badType = await ctx.app.inject({
      method: 'POST',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(reviewer),
      payload: {
        ruleCwe: 'CWE-89',
        filePath: 'src/a.ts',
        symbolName: 'handler',
        astHash: 'f'.repeat(64),
        decisionType: 'nope',
        rationale: 'because',
      },
    });
    expect(badType.statusCode).toBe(400);

    const badExpiry = await ctx.app.inject({
      method: 'POST',
      url: `/api/repos/${repo.id}/decisions`,
      headers: authHeaders(reviewer),
      payload: {
        ruleCwe: 'CWE-89',
        filePath: 'src/a.ts',
        symbolName: 'handler',
        astHash: 'f'.repeat(64),
        decisionType: 'suppress',
        rationale: 'because',
        expiresAt: 'tomorrow',
      },
    });
    expect(badExpiry.statusCode).toBe(400);

    // An unknown decision is 404 (the RBAC pre handler resolves it first); an
    // existing decision with an unsupported status is a validation error.
    const unknownWithBadStatus = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/decisions/${randomUUID()}`,
      headers: authHeaders(reviewer),
      payload: { status: 'suspended_drift' },
    });
    expect(unknownWithBadStatus.statusCode).toBe(404);

    const existing = await ctx.store.decisions.create(
      repo.id,
      {
        ruleCwe: 'CWE-89',
        filePath: 'src/a.ts',
        symbolName: 'handler',
        astHash: 'a'.repeat(64),
        decisionType: 'suppress',
        rationale: 'because',
        expiresAt: null,
      },
      'reviewer',
    );

    const badStatus = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/decisions/${existing.id}`,
      headers: authHeaders(reviewer),
      payload: { status: 'suspended_drift' },
    });
    expect(badStatus.statusCode).toBe(400);
    expect(badStatus.json().error.code).toBe('validation');

    const badQuery = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}/decisions?status=whatever`,
      headers: authHeaders(reviewer),
    });
    expect(badQuery.statusCode).toBe(400);
  });
});
