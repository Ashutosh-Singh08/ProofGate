import { describe, expect, it } from 'vitest';
import { roleForPermissions, syncUserRepositories } from '../src/github/installations';
import { createLogger } from '../src/logger';
import { createMemoryStore } from '../src/stores/memory';
import { fakeFetch } from './helpers';

const logger = createLogger({ level: 'silent' });

async function user(store: ReturnType<typeof createMemoryStore>) {
  return store.users.upsertFromGithub({ githubId: 4242, username: 'octocat', avatarUrl: null });
}

describe('roleForPermissions', () => {
  it('maps the permission GitHub reports for the user', () => {
    expect(roleForPermissions({ admin: true, push: true, pull: true })).toBe('admin');
    expect(roleForPermissions({ maintain: true, push: true, pull: true })).toBe('reviewer');
    expect(roleForPermissions({ push: true, pull: true })).toBe('reviewer');
    expect(roleForPermissions({ pull: true })).toBe('viewer');
    expect(roleForPermissions(undefined)).toBe('viewer');
  });
});

describe('syncUserRepositories', () => {
  it('records every repository the user may access, with the role GitHub reports', async () => {
    const store = createMemoryStore();
    const octocat = await user(store);

    const stub = fakeFetch((url) => {
      if (url.includes('/user/installations?')) {
        return { body: { total_count: 1, installations: [{ id: 99, account: { login: 'acme' } }] } };
      }
      if (url.includes('/user/installations/99/repositories')) {
        return {
          body: {
            total_count: 2,
            repositories: [
              {
                id: 1,
                full_name: 'acme/api',
                default_branch: 'main',
                private: false,
                permissions: { admin: true, push: true, pull: true },
              },
              {
                id: 2,
                full_name: 'acme/web',
                default_branch: 'trunk',
                private: true,
                permissions: { push: true, pull: true },
              },
            ],
          },
        };
      }
      return { status: 404, body: {} };
    });

    const result = await syncUserRepositories({
      token: 'gho_token',
      userId: octocat.id,
      store,
      fetchImpl: stub.impl,
      logger,
    });

    expect(result).toEqual({ installations: 1, repositories: 2, failures: 0 });

    // The user's own token is what GitHub is asked with.
    for (const call of stub.calls) {
      const headers = new Headers(call.init.headers as ConstructorParameters<typeof Headers>[0]);
      expect(headers.get('authorization')).toBe('Bearer gho_token');
    }

    const page = await store.repos.listForUser(octocat.id, { limit: 20, cursor: null });
    expect(page.items.map((item) => ({ fullName: item.fullName, role: item.role })).sort((a, b) => (a.fullName < b.fullName ? -1 : 1))).toEqual([
      { fullName: 'acme/api', role: 'admin' },
      { fullName: 'acme/web', role: 'reviewer' },
    ]);

    const api = await store.repos.findByGithubRepoId(1);
    expect(api).toMatchObject({ fullName: 'acme/api', defaultBranch: 'main', isPrivate: false, installationId: 99 });
    const web = await store.repos.findByGithubRepoId(2);
    expect(web).toMatchObject({ fullName: 'acme/web', defaultBranch: 'trunk', isPrivate: true, installationId: 99 });
  });

  it('is idempotent: a second sign-in does not duplicate a repository', async () => {
    const store = createMemoryStore();
    const octocat = await user(store);
    const stub = fakeFetch((url) => {
      if (url.includes('/user/installations?')) return { body: { total_count: 1, installations: [{ id: 7 }] } };
      if (url.includes('/user/installations/7/repositories')) {
        return {
          body: {
            total_count: 1,
            repositories: [{ id: 5, full_name: 'acme/api', default_branch: 'main', private: false, permissions: { admin: true } }],
          },
        };
      }
      return { status: 404, body: {} };
    });

    await syncUserRepositories({ token: 't', userId: octocat.id, store, fetchImpl: stub.impl, logger });
    await syncUserRepositories({ token: 't', userId: octocat.id, store, fetchImpl: stub.impl, logger });

    const page = await store.repos.listForUser(octocat.id, { limit: 20, cursor: null });
    expect(page.items).toHaveLength(1);
  });

  it('reports a failure instead of throwing when GitHub refuses', async () => {
    const store = createMemoryStore();
    const octocat = await user(store);
    const stub = fakeFetch(() => ({ status: 403, body: { message: 'forbidden' } }));

    const result = await syncUserRepositories({ token: 't', userId: octocat.id, store, fetchImpl: stub.impl, logger });

    expect(result).toEqual({ installations: 0, repositories: 0, failures: 1 });
    expect(await store.repos.listForUser(octocat.id, { limit: 20, cursor: null })).toEqual({ items: [], hasMore: false });
  });

  it('reports a failure instead of throwing when the request itself fails', async () => {
    const store = createMemoryStore();
    const octocat = await user(store);
    const stub = fakeFetch(() => {
      throw new Error('network down');
    });

    const result = await syncUserRepositories({ token: 't', userId: octocat.id, store, fetchImpl: stub.impl, logger });

    expect(result).toEqual({ installations: 0, repositories: 0, failures: 1 });
  });

  it('counts an unexpected body and a malformed entry as failures, and keeps the good ones', async () => {
    const store = createMemoryStore();
    const octocat = await user(store);
    const stub = fakeFetch((url) => {
      if (url.includes('/user/installations?')) return { body: { total_count: 1, installations: [{ id: 3 }, { nope: true }] } };
      if (url.includes('/user/installations/3/repositories')) {
        return {
          body: {
            total_count: 2,
            repositories: [{ full_name: 'acme/no-id' }, { id: 8, full_name: 'acme/ok', permissions: { pull: true } }],
          },
        };
      }
      return { status: 404, body: {} };
    });

    const result = await syncUserRepositories({ token: 't', userId: octocat.id, store, fetchImpl: stub.impl, logger });

    expect(result).toEqual({ installations: 1, repositories: 1, failures: 2 });
    const page = await store.repos.listForUser(octocat.id, { limit: 20, cursor: null });
    expect(page.items.map((item) => [item.fullName, item.role])).toEqual([['acme/ok', 'viewer']]);
  });
});
