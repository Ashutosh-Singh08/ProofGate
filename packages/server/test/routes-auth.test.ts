import { afterEach, describe, expect, it } from 'vitest';
import { createTestServer, fakeFetch, type TestContext } from './helpers';

function setCookieValue(header: string | string[] | undefined, name: string): string | undefined {
  const list = Array.isArray(header) ? header : header === undefined ? [] : [header];
  for (const entry of list) {
    for (const part of entry.split(';')) {
      const [key, value] = part.split('=');
      if (key?.trim() === name) return value === undefined ? '' : decodeURIComponent(value.trim());
    }
  }
  return undefined;
}

describe('auth routes', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  it('redirects to GitHub and sets a short-lived state cookie', async () => {
    ctx = await createTestServer({
      env: {
        GITHUB_CLIENT_ID: 'client-123',
        GITHUB_CLIENT_SECRET: 'secret-123',
        GITHUB_CALLBACK_URL: 'http://127.0.0.1:8080/api/auth/github/callback',
      },
    });

    const response = await ctx.app.inject({ method: 'GET', url: '/api/auth/github/login' });
    expect(response.statusCode).toBe(302);

    const location = response.headers.location as string;
    expect(location.startsWith('https://github.com/login/oauth/authorize?')).toBe(true);
    expect(location).toContain('client_id=client-123');
    expect(location).toContain('redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fapi%2Fauth%2Fgithub%2Fcallback');

    const state = setCookieValue(response.headers['set-cookie'], 'pg_oauth_state');
    expect(state).toBeTruthy();
    expect(location).toContain(`state=${encodeURIComponent(state!)}`);
    expect(response.headers['set-cookie']).toContain('HttpOnly');
  });

  it('refuses the login redirect when OAuth is not configured', async () => {
    ctx = await createTestServer({ env: { GITHUB_CLIENT_ID: undefined, GITHUB_CLIENT_SECRET: undefined } });

    const response = await ctx.app.inject({ method: 'GET', url: '/api/auth/github/login' });
    expect(response.statusCode).toBe(500);
    expect(response.json().error.code).toBe('internal');
    expect(response.json().error.message).toContain('OAuth is not configured');
  });

  it('rejects a callback whose state does not match the cookie', async () => {
    ctx = await createTestServer({
      env: { GITHUB_CLIENT_ID: 'client-123', GITHUB_CLIENT_SECRET: 'secret-123' },
    });

    const response = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/github/callback?code=abc&state=expected-state',
      headers: { cookie: 'pg_oauth_state=something-else' },
    });

    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({
      error: { code: 'unauthorized', message: 'oauth state mismatch' },
    });
  });

  it('rejects a callback with a missing state cookie', async () => {
    ctx = await createTestServer({
      env: { GITHUB_CLIENT_ID: 'client-123', GITHUB_CLIENT_SECRET: 'secret-123' },
    });

    const response = await ctx.app.inject({ method: 'GET', url: '/api/auth/github/callback?code=abc&state=x' });
    expect(response.statusCode).toBe(401);
  });

  it('validates the callback query', async () => {
    ctx = await createTestServer({
      env: { GITHUB_CLIENT_ID: 'client-123', GITHUB_CLIENT_SECRET: 'secret-123' },
    });

    const response = await ctx.app.inject({ method: 'GET', url: '/api/auth/github/callback?code=abc' });
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('validation');
  });

  it('exchanges the code, upserts the user, issues pg_session and redirects to the dashboard', async () => {
    const fetchStub = fakeFetch((url) => {
      if (url.endsWith('/login/oauth/access_token')) {
        return { body: { access_token: 'gho_token', token_type: 'bearer' } };
      }
      if (url.endsWith('/user')) {
        return { body: { id: 4242, login: 'octocat', avatar_url: 'https://avatars.example/octocat' } };
      }
      return { status: 404, body: { message: 'unexpected url' } };
    });

    ctx = await createTestServer({
      env: { GITHUB_CLIENT_ID: 'client-123', GITHUB_CLIENT_SECRET: 'secret-123' },
      oauthFetch: fetchStub.impl,
    });

    const login = await ctx.app.inject({ method: 'GET', url: '/api/auth/github/login' });
    const state = setCookieValue(login.headers['set-cookie'], 'pg_oauth_state')!;

    const callback = await ctx.app.inject({
      method: 'GET',
      url: `/api/auth/github/callback?code=the-code&state=${encodeURIComponent(state)}`,
      headers: { cookie: `pg_oauth_state=${encodeURIComponent(state)}` },
    });

    expect(callback.statusCode).toBe(302);
    expect(callback.headers.location).toBe('/dashboard');

    const session = setCookieValue(callback.headers['set-cookie'], 'pg_session');
    expect(session).toBeTruthy();

    // The token exchange and the user lookup really happened over HTTP.
    expect(fetchStub.calls.map((call) => call.url)).toEqual([
      'https://github.com/login/oauth/access_token',
      'https://api.github.com/user',
    ]);
    const exchangeBody = JSON.parse(String(fetchStub.calls[0]!.init.body));
    expect(exchangeBody).toMatchObject({ client_id: 'client-123', code: 'the-code' });

    const me = await ctx.app.inject({ method: 'GET', url: '/api/auth/me', headers: { cookie: `pg_session=${encodeURIComponent(session!)}` } });
    expect(me.statusCode).toBe(200);
    expect(me.json()).toEqual({
      id: expect.any(String),
      username: 'octocat',
      avatarUrl: 'https://avatars.example/octocat',
    });
  });

  it('accepts a bearer token and rejects a missing or bogus session', async () => {
    ctx = await createTestServer({ env: { GITHUB_CLIENT_ID: 'c', GITHUB_CLIENT_SECRET: 's' } });
    const user = await ctx.store.users.upsertFromGithub({ githubId: 7, username: 'tester', avatarUrl: null });
    const token = ctx.app.jwt.sign({ sub: user.id, username: user.username, avatarUrl: null }, { expiresIn: 3600 });

    const withBearer = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(withBearer.statusCode).toBe(200);
    expect(withBearer.json().username).toBe('tester');

    const missing = await ctx.app.inject({ method: 'GET', url: '/api/auth/me' });
    expect(missing.statusCode).toBe(401);
    expect(missing.json().error.code).toBe('unauthorized');

    const bogus = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      headers: { authorization: 'Bearer not-a-jwt' },
    });
    expect(bogus.statusCode).toBe(401);
  });

  it('rejects a session for a user that no longer exists', async () => {
    ctx = await createTestServer({ env: { GITHUB_CLIENT_ID: 'c', GITHUB_CLIENT_SECRET: 's' } });
    const token = ctx.app.jwt.sign({ sub: '00000000-0000-4000-8000-000000000000', username: 'ghost', avatarUrl: null }, { expiresIn: 3600 });

    const response = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(response.statusCode).toBe(401);
  });

  it('clears the session cookie on logout', async () => {
    ctx = await createTestServer({ env: { GITHUB_CLIENT_ID: 'c', GITHUB_CLIENT_SECRET: 's' } });
    const response = await ctx.app.inject({ method: 'POST', url: '/api/auth/logout' });

    expect(response.statusCode).toBe(204);
    expect(response.body).toBe('');
    const cookie = String(response.headers['set-cookie']);
    expect(cookie).toContain('pg_session=');
    expect(cookie).toContain('Max-Age=0');
  });

  it('records the repositories the signed-in user may access', async () => {
    const oauth = fakeFetch((url) => {
      if (url.endsWith('/login/oauth/access_token')) return { body: { access_token: 'gho_token' } };
      if (url.endsWith('/user')) return { body: { id: 4242, login: 'octocat', avatar_url: null } };
      return { status: 404, body: {} };
    });
    const github = fakeFetch((url) => {
      if (url.includes('/user/installations?')) return { body: { total_count: 1, installations: [{ id: 99 }] } };
      if (url.includes('/user/installations/99/repositories')) {
        return {
          body: {
            total_count: 1,
            repositories: [
              { id: 1, full_name: 'acme/api', default_branch: 'main', private: false, permissions: { admin: true } },
            ],
          },
        };
      }
      return { status: 404, body: {} };
    });

    ctx = await createTestServer({
      env: { GITHUB_CLIENT_ID: 'client-123', GITHUB_CLIENT_SECRET: 'secret-123' },
      oauthFetch: oauth.impl,
      githubFetch: github.impl,
    });

    const login = await ctx.app.inject({ method: 'GET', url: '/api/auth/github/login' });
    const state = setCookieValue(login.headers['set-cookie'], 'pg_oauth_state')!;
    const callback = await ctx.app.inject({
      method: 'GET',
      url: `/api/auth/github/callback?code=the-code&state=${encodeURIComponent(state)}`,
      headers: { cookie: `pg_oauth_state=${encodeURIComponent(state)}` },
    });
    expect(callback.statusCode).toBe(302);

    const session = setCookieValue(callback.headers['set-cookie'], 'pg_session')!;
    const repos = await ctx.app.inject({
      method: 'GET',
      url: '/api/repos?limit=20',
      headers: { cookie: `pg_session=${encodeURIComponent(session)}` },
    });

    expect(repos.statusCode).toBe(200);
    expect(repos.json().items).toEqual([
      expect.objectContaining({ fullName: 'acme/api', role: 'admin', lastScanAt: null, lastGateStatus: null }),
    ]);
  });

  it('signs in even when the repository sync fails', async () => {
    const oauth = fakeFetch((url) => {
      if (url.endsWith('/login/oauth/access_token')) return { body: { access_token: 'gho_token' } };
      if (url.endsWith('/user')) return { body: { id: 4242, login: 'octocat', avatar_url: null } };
      return { status: 404, body: {} };
    });
    const github = fakeFetch(() => ({ status: 500, body: { message: 'boom' } }));

    ctx = await createTestServer({
      env: { GITHUB_CLIENT_ID: 'client-123', GITHUB_CLIENT_SECRET: 'secret-123' },
      oauthFetch: oauth.impl,
      githubFetch: github.impl,
    });

    const login = await ctx.app.inject({ method: 'GET', url: '/api/auth/github/login' });
    const state = setCookieValue(login.headers['set-cookie'], 'pg_oauth_state')!;
    const callback = await ctx.app.inject({
      method: 'GET',
      url: `/api/auth/github/callback?code=the-code&state=${encodeURIComponent(state)}`,
      headers: { cookie: `pg_oauth_state=${encodeURIComponent(state)}` },
    });

    expect(callback.statusCode).toBe(302);
    expect(callback.headers.location).toBe('/dashboard');
    const session = setCookieValue(callback.headers['set-cookie'], 'pg_session');
    expect(session).toBeTruthy();

    const me = await ctx.app.inject({
      method: 'GET',
      url: '/api/auth/me',
      headers: { cookie: `pg_session=${encodeURIComponent(session!)}` },
    });
    expect(me.statusCode).toBe(200);
  });
});
