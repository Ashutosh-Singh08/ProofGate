/**
 * Repository sync at sign-in.
 *
 * A repository only becomes visible to a user through `repo_members`, and the
 * only writer of `repositories` is the pull-request webhook. Without a
 * membership, a freshly deployed server answers `GET /api/repos` with an empty
 * list and every repository route with `403` — the dashboard would look broken
 * even though login works.
 *
 * So the OAuth callback asks GitHub, with the user's own access token, which
 * installations of the app that user may access and which repositories each
 * installation covers, and records the answer: the repository (idempotently)
 * and the user's role, taken from the permission GitHub reports for that user
 * (`admin` → admin, write/maintain → reviewer, otherwise viewer).
 *
 * This never fails a sign-in: a GitHub error, an unexpected body or a store
 * error is logged and counted, and the caller continues.
 */

import type { Logger } from '../logger';
import type { Role, Store } from '../stores/types';

export interface UserRepositorySyncOptions {
  /** The user's OAuth access token (the one the callback just exchanged). */
  token: string;
  /** The ProofGate user the repositories are granted to. */
  userId: string;
  store: Store;
  /** Defaults to `https://api.github.com`. */
  apiBaseUrl?: string;
  fetchImpl?: typeof fetch;
  logger?: Logger;
  /** Pages fetched per endpoint (100 items each). Defaults to 5. */
  maxPages?: number;
}

export interface UserRepositorySyncResult {
  installations: number;
  repositories: number;
  /** Installations or repositories that could not be read or written. */
  failures: number;
}

interface GitHubInstallation {
  id?: unknown;
}

interface GitHubRepository {
  id?: unknown;
  full_name?: unknown;
  default_branch?: unknown;
  private?: unknown;
  permissions?: { admin?: unknown; maintain?: unknown; push?: unknown; pull?: unknown };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/** The role ProofGate records for the permission GitHub reports for the user. */
export function roleForPermissions(permissions: GitHubRepository['permissions']): Role {
  if (permissions?.admin === true) return 'admin';
  if (permissions?.maintain === true || permissions?.push === true) return 'reviewer';
  return 'viewer';
}

export async function syncUserRepositories(
  options: UserRepositorySyncOptions,
): Promise<UserRepositorySyncResult> {
  const apiBaseUrl = (options.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const maxPages = Math.max(1, options.maxPages ?? 5);
  const result: UserRepositorySyncResult = { installations: 0, repositories: 0, failures: 0 };

  async function getPage(path: string, page: number): Promise<Record<string, unknown> | null> {
    const url = `${apiBaseUrl}${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`;
    const response = await fetchImpl(url, {
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${options.token}`,
        'user-agent': 'proofgate-server',
        'x-github-api-version': '2022-11-28',
      },
    });
    if (!response.ok) {
      options.logger?.warn({ path, page, status: response.status }, 'github repository sync request failed');
      return null;
    }
    const body: unknown = await response.json().catch(() => null);
    if (!isRecord(body)) {
      options.logger?.warn({ path, page }, 'github repository sync returned an unexpected body');
      return null;
    }
    return body;
  }

  /** Every item of a paginated endpoint, or `null` when a page cannot be read. */
  async function collect(path: string, key: string): Promise<unknown[] | null> {
    const items: unknown[] = [];
    for (let page = 1; page <= maxPages; page += 1) {
      const body = await getPage(path, page);
      if (!body) return page === 1 ? null : items;
      const list = body[key];
      if (!Array.isArray(list)) return page === 1 ? null : items;
      items.push(...list);
      const total = typeof body.total_count === 'number' ? body.total_count : null;
      if (list.length < 100 || (total !== null && items.length >= total)) break;
    }
    return items;
  }

  let installations: unknown[] | null;
  try {
    installations = await collect('/user/installations', 'installations');
  } catch (error) {
    options.logger?.warn({ err: error }, 'github repository sync could not list installations');
    return { ...result, failures: result.failures + 1 };
  }
  if (installations === null) {
    return { ...result, failures: result.failures + 1 };
  }

  for (const raw of installations) {
    const installationId = isRecord(raw) ? (raw as GitHubInstallation).id : undefined;
    if (typeof installationId !== 'number') {
      result.failures += 1;
      continue;
    }
    result.installations += 1;

    let repositories: unknown[] | null;
    try {
      repositories = await collect(`/user/installations/${installationId}/repositories`, 'repositories');
    } catch (error) {
      options.logger?.warn({ err: error, installationId }, 'github repository sync could not list repositories');
      result.failures += 1;
      continue;
    }
    if (repositories === null) {
      result.failures += 1;
      continue;
    }

    for (const entry of repositories) {
      const repo = isRecord(entry) ? (entry as GitHubRepository) : null;
      if (!repo || typeof repo.id !== 'number' || typeof repo.full_name !== 'string') {
        result.failures += 1;
        continue;
      }
      try {
        const record = await options.store.repos.upsertFromGithub({
          githubRepoId: repo.id,
          fullName: repo.full_name,
          defaultBranch: typeof repo.default_branch === 'string' ? repo.default_branch : null,
          isPrivate: repo.private === true,
          installationId,
        });
        await options.store.repos.setMember(record.id, options.userId, roleForPermissions(repo.permissions));
        result.repositories += 1;
      } catch (error) {
        options.logger?.warn({ err: error, fullName: repo.full_name }, 'github repository sync could not store a repository');
        result.failures += 1;
      }
    }
  }

  options.logger?.info(
    { installations: result.installations, repositories: result.repositories, failures: result.failures },
    'repository sync finished',
  );
  return result;
}
