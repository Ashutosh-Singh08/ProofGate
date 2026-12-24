import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { unauthorized } from '../errors';
import { assertOauthConfigured, requireAuth } from '../http/auth';
import { syncUserRepositories } from '../github/installations';
import {
  clearSessionCookie,
  clearStateCookie,
  readOAuthState,
  setSessionCookie,
  setStateCookie,
} from '../http/session';
import type { SessionPayload } from '../http/types';
import { parseOrThrow } from '../http/validation';
import type { RouteDeps } from './deps';

const CallbackQuerySchema = z.object({
  code: z.string().min(1),
  state: z.string().min(1),
});

export function registerAuthRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const secure = deps.config.COOKIE_SECURE;

  /** 302 to GitHub, with a short-lived state cookie. */
  app.get('/api/auth/github/login', async (_request, reply) => {
    assertOauthConfigured(deps.oauth.configured);

    const state = randomUUID();
    setStateCookie(reply, state, deps.config.OAUTH_STATE_TTL_SECONDS, secure);

    const url = deps.oauth.authorizeUrl(state);
    return reply.redirect(url, 302);
  });

  /** Verifies the state, exchanges the code, upserts the user, issues a session. */
  app.get('/api/auth/github/callback', async (request, reply) => {
    assertOauthConfigured(deps.oauth.configured);

    const query = parseOrThrow<{ code: string; state: string }>(CallbackQuerySchema, request.query, 'query string');
    const expected = readOAuthState(request);
    clearStateCookie(reply, secure);

    if (!expected || expected !== query.state) {
      throw unauthorized('oauth state mismatch');
    }

    const accessToken = await deps.oauth.exchangeCode(query.code);
    const profile = await deps.oauth.fetchUser(accessToken);
    const user = await deps.store.users.upsertFromGithub({
      githubId: profile.id,
      username: profile.login,
      avatarUrl: profile.avatarUrl,
    });

    const payload: SessionPayload = { sub: user.id, username: user.username, avatarUrl: user.avatarUrl };
    const token = app.jwt.sign(payload, { expiresIn: deps.config.SESSION_TTL_SECONDS });
    setSessionCookie(reply, token, deps.config.SESSION_TTL_SECONDS, secure);

    // Record which repositories this user may read. Without it the dashboard
    // would list nothing until a webhook happened to create the rows. A
    // failure here never breaks the sign-in.
    await syncUserRepositories({
      token: accessToken,
      userId: user.id,
      store: deps.store,
      apiBaseUrl: deps.config.GITHUB_API_BASE_URL,
      ...(deps.githubFetch ? { fetchImpl: deps.githubFetch } : {}),
      logger: deps.logger,
    }).catch((error: unknown) => {
      deps.logger.warn({ err: error }, 'repository sync after sign-in failed');
    });

    return reply.redirect(deps.config.DASHBOARD_URL, 302);
  });

  app.post('/api/auth/logout', async (_request, reply) => {
    clearSessionCookie(reply, secure);
    return reply.code(204).send();
  });

  app.get('/api/auth/me', { preHandler: requireAuth({ app, store: deps.store }) }, async (request) => {
    const user = request.authUser!;
    return { id: user.id, username: user.username, avatarUrl: user.avatarUrl };
  });
}
