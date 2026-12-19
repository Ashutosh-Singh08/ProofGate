import { afterEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { addMember, authHeaders, createRepo, createTestServer, createUser, type TestContext } from './helpers';
import { compareKeyset } from '../src/util/cursor';

describe('repository routes', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  it('lists only the repositories the caller is a member of, in keyset order', async () => {
    ctx = await createTestServer();
    const alice = await createUser(ctx, 'alice');
    const bob = await createUser(ctx, 'bob');

    const mine = [];
    for (let index = 0; index < 5; index += 1) {
      const repo = await createRepo(ctx, { fullName: `acme/service-${index}` });
      await addMember(ctx, repo.id, alice.id, 'viewer');
      mine.push(repo);
    }
    const foreign = await createRepo(ctx, { fullName: 'other/project' });
    await addMember(ctx, foreign.id, bob.id, 'admin');

    const first = await ctx.app.inject({ method: 'GET', url: '/api/repos?limit=2', headers: authHeaders(alice) });
    expect(first.statusCode).toBe(200);
    const firstPage = first.json();
    expect(firstPage.items).toHaveLength(2);
    expect(firstPage.nextCursor).toBeTypeOf('string');

    const seen: string[] = firstPage.items.map((item: { id: string }) => item.id);
    let cursor: string | null = firstPage.nextCursor;

    while (cursor) {
      const page = await ctx.app.inject({
        method: 'GET',
        url: `/api/repos?limit=2&cursor=${encodeURIComponent(cursor)}`,
        headers: authHeaders(alice),
      });
      expect(page.statusCode).toBe(200);
      const body = page.json();
      seen.push(...body.items.map((item: { id: string }) => item.id));
      cursor = body.nextCursor;
    }

    expect(seen).toHaveLength(5);
    expect(new Set(seen).size).toBe(5);
    expect(seen).not.toContain(foreign.id);
    expect(new Set(seen)).toEqual(new Set(mine.map((repo) => repo.id)));

    // Every page boundary keeps the documented (created_at DESC, id DESC) order.
    const repos = await Promise.all(seen.map((id) => ctx.store.repos.findById(id)));
    const keys = repos.map((repo) => ({ createdAt: repo!.createdAt, id: repo!.id }));
    for (let index = 1; index < keys.length; index += 1) {
      expect(compareKeyset(keys[index - 1]!, keys[index]!)).toBeLessThan(0);
    }

    const shape = firstPage.items[0];
    expect(Object.keys(shape).sort()).toEqual(['fullName', 'id', 'lastGateStatus', 'lastScanAt', 'role']);
  });

  it('keeps keyset pages stable when a new repository appears mid-pagination', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');

    const created = [];
    for (let index = 0; index < 4; index += 1) {
      const repo = await createRepo(ctx, { fullName: `acme/repo-${index}` });
      await addMember(ctx, repo.id, user.id, 'viewer');
      created.push(repo.id);
    }

    const page1 = await ctx.app.inject({ method: 'GET', url: '/api/repos?limit=2', headers: authHeaders(user) });
    const body1 = page1.json();

    // A new repository is inserted between the two requests.
    const late = await createRepo(ctx, { fullName: 'acme/late' });
    await addMember(ctx, late.id, user.id, 'viewer');

    const page2 = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos?limit=2&cursor=${encodeURIComponent(body1.nextCursor)}`,
      headers: authHeaders(user),
    });
    const body2 = page2.json();

    const ids = [...body1.items, ...body2.items].map((item: { id: string }) => item.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of body1.items.map((item: { id: string }) => item.id)) {
      expect(body2.items.map((item: { id: string }) => item.id)).not.toContain(id);
    }
    expect(created).toContain(ids[0]);
  });

  it('requires authentication', async () => {
    ctx = await createTestServer();
    const response = await ctx.app.inject({ method: 'GET', url: '/api/repos' });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('unauthorized');
  });

  it('validates limit and cursor', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');

    const badLimit = await ctx.app.inject({ method: 'GET', url: '/api/repos?limit=0', headers: authHeaders(user) });
    expect(badLimit.statusCode).toBe(400);
    expect(badLimit.json().error.code).toBe('validation');

    const badCursor = await ctx.app.inject({
      method: 'GET',
      url: '/api/repos?cursor=not-a-cursor',
      headers: authHeaders(user),
    });
    expect(badCursor.statusCode).toBe(400);
    expect(badCursor.json().error.code).toBe('validation');
  });

  it('returns 404 for an unknown repository and 403 for a non-member', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });

    const unknown = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${randomUUID()}`,
      headers: authHeaders(user),
    });
    expect(unknown.statusCode).toBe(404);
    expect(unknown.json().error.code).toBe('not_found');

    const nonMember = await ctx.app.inject({
      method: 'GET',
      url: `/api/repos/${repo.id}`,
      headers: authHeaders(user),
    });
    expect(nonMember.statusCode).toBe(403);
    expect(nonMember.json().error.code).toBe('forbidden');

    const malformed = await ctx.app.inject({
      method: 'GET',
      url: '/api/repos/not-a-uuid',
      headers: authHeaders(user),
    });
    expect(malformed.statusCode).toBe(404);
  });

  it('returns the repository configuration to a viewer', async () => {
    ctx = await createTestServer();
    const user = await createUser(ctx, 'alice');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, user.id, 'viewer');

    const response = await ctx.app.inject({ method: 'GET', url: `/api/repos/${repo.id}`, headers: authHeaders(user) });
    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.id).toBe(repo.id);
    expect(body.fullName).toBe('acme/api');
    expect(body.role).toBe('viewer');
    expect(body.createdAt).toBeTypeOf('string');
    expect(body.config).toBeTypeOf('object');
  });

  it('allows only admins to change the configuration', async () => {
    ctx = await createTestServer();
    const viewer = await createUser(ctx, 'viewer');
    const reviewer = await createUser(ctx, 'reviewer');
    const admin = await createUser(ctx, 'admin');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, viewer.id, 'viewer');
    await addMember(ctx, repo.id, reviewer.id, 'reviewer');
    await addMember(ctx, repo.id, admin.id, 'admin');

    const config = { schemaVersion: 1, maxFiles: 25, maxDepth: 4, disabledRules: ['ssrf'] };
    const patch = (user: typeof viewer) =>
      ctx.app.inject({
        method: 'PATCH',
        url: `/api/repos/${repo.id}`,
        headers: authHeaders(user),
        payload: { config },
      });

    expect((await patch(viewer)).statusCode).toBe(403);
    expect((await patch(reviewer)).statusCode).toBe(403);

    const allowed = await patch(admin);
    expect(allowed.statusCode).toBe(200);
    expect(allowed.json().config.maxFiles).toBe(25);
    expect(allowed.json().role).toBe('admin');

    const stored = await ctx.store.repos.findById(repo.id);
    expect(stored?.config.maxFiles).toBe(25);
    expect(stored?.config.disabledRules).toEqual(['ssrf']);
  });

  it('rejects an invalid configuration payload', async () => {
    ctx = await createTestServer();
    const admin = await createUser(ctx, 'admin');
    const repo = await createRepo(ctx, { fullName: 'acme/api' });
    await addMember(ctx, repo.id, admin.id, 'admin');

    const negative = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/repos/${repo.id}`,
      headers: authHeaders(admin),
      payload: { config: { schemaVersion: 1, maxFiles: -5 } },
    });
    expect(negative.statusCode).toBe(400);
    expect(negative.json().error.code).toBe('validation');

    const unknownKey = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/repos/${repo.id}`,
      headers: authHeaders(admin),
      payload: { config: { schemaVersion: 1, suppressEverything: true } },
    });
    expect(unknownKey.statusCode).toBe(400);

    const missingConfig = await ctx.app.inject({
      method: 'PATCH',
      url: `/api/repos/${repo.id}`,
      headers: authHeaders(admin),
      payload: {},
    });
    expect(missingConfig.statusCode).toBe(400);
  });
});
