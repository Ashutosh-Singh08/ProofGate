import type { FastifyInstance, FastifyReply, FastifyRequest, preHandlerHookHandler } from 'fastify';
import { forbidden, internal, notFound, unauthorized } from '../errors';
import type { Role, Store } from '../stores/types';
import type { AuthenticatedUser, SessionPayload } from './types';
import { readSessionToken } from './session';

export interface AuthDeps {
  app: FastifyInstance;
  store: Store;
}

const ROLE_RANK: Record<Role, number> = { viewer: 1, reviewer: 2, admin: 3 };

export function hasRole(actual: Role, required: Role): boolean {
  return ROLE_RANK[actual] >= ROLE_RANK[required];
}

/**
 * Membership check used by `requireRole` and by handlers whose repository id
 * is only known after validation (query string or body).
 */
export async function assertRepoRole(deps: AuthDeps, repoId: string, userId: string, required: Role): Promise<Role> {
  const role = await deps.store.repos.roleFor(repoId, userId);
  if (!role) {
    const repo = await deps.store.repos.findById(repoId);
    if (!repo) throw notFound('repository not found');
    throw forbidden('you are not a member of this repository');
  }
  if (!hasRole(role, required)) {
    throw forbidden(`this action requires the ${required} role`);
  }
  return role;
}

/**
 * Require a valid session and attach `request.authUser`.
 *
 * The session is a JWT; the user must still exist in Postgres, so a deleted
 * account cannot keep a working cookie.
 */
export function requireAuth(deps: AuthDeps): preHandlerHookHandler {
  return async (request: FastifyRequest): Promise<void> => {
    const token = readSessionToken(request);
    let payload: SessionPayload;
    try {
      payload = await deps.app.jwt.verify<SessionPayload>(token);
    } catch {
      throw unauthorized('session is invalid or expired');
    }

    const user = await deps.store.users.findById(payload.sub);
    if (!user) throw unauthorized('session refers to an unknown user');

    const authenticated: AuthenticatedUser = {
      id: user.id,
      username: user.username,
      avatarUrl: user.avatarUrl,
    };
    request.authUser = authenticated;
  };
}

export type RepoIdResolver = (request: FastifyRequest) => Promise<string | null>;

/**
 * Require the caller to be a member of the repository with at least `required`.
 *
 * Unknown resources are `404`, non-members are `403`, and a member with an
 * insufficient role is `403` — exactly as `docs/API.md` specifies.
 */
export function requireRole(deps: AuthDeps, resolver: RepoIdResolver, required: Role): preHandlerHookHandler {
  return async (request: FastifyRequest, _reply: FastifyReply): Promise<void> => {
    const user = request.authUser;
    if (!user) throw unauthorized();

    const repoId = await resolver(request);
    if (!repoId) throw notFound('resource not found');

    request.repoRole = await assertRepoRole(deps, repoId, user.id, required);
  };
}

/** Resolvers for the parameters and bodies the API exposes. */
export const resolvers = {
  fromParams:
    (key: string): RepoIdResolver =>
    async (request) => {
      const params = request.params as Record<string, string | undefined>;
      return params[key] ?? null;
    },
  fromQuery:
    (key: string): RepoIdResolver =>
    async (request) => {
      const query = request.query as Record<string, string | undefined>;
      return query[key] ?? null;
    },
  fromScan:
    (deps: AuthDeps): RepoIdResolver =>
    async (request) => {
      const params = request.params as { scanId?: string };
      if (!params.scanId) return null;
      const scan = await deps.store.scans.get(params.scanId);
      return scan ? scan.repoId : null;
    },
  fromFinding:
    (deps: AuthDeps): RepoIdResolver =>
    async (request) => {
      const params = request.params as { findingId?: string };
      if (!params.findingId) return null;
      const finding = await deps.store.findings.get(params.findingId);
      return finding ? finding.repoId : null;
    },
  fromDecision:
    (deps: AuthDeps): RepoIdResolver =>
    async (request) => {
      const params = request.params as { decisionId?: string };
      if (!params.decisionId) return null;
      const decision = await deps.store.decisions.get(params.decisionId);
      return decision ? decision.repoId : null;
    },
  fromVerification:
    (deps: AuthDeps): RepoIdResolver =>
    async (request) => {
      const params = request.params as { jobId?: string };
      if (!params.jobId) return null;
      const verification = await deps.store.verifications.get(params.jobId);
      return verification ? verification.repoId : null;
    },
};

export function assertOauthConfigured(configured: boolean): void {
  if (!configured) {
    throw internal('GitHub OAuth is not configured; set GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and GITHUB_CALLBACK_URL');
  }
}
