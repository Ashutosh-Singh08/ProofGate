import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { Logger } from '../logger';
import type { MaterializedRepo, RepoSource, RepoSourceRequest } from './types';

export interface LocalPathRepoSourceOptions {
  /** `owner/name` -> absolute checkout path. */
  mapping?: Map<string, string>;
  /** Fallback root: `<reposDir>/<owner>/<name>`. */
  reposDir?: string;
  logger?: Logger;
}

export class RepoSourceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RepoSourceError';
  }
}

function git(args: string[], cwd: string): string | null {
  try {
    return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch {
    return null;
  }
}

/**
 * Use a checkout that already exists on this machine.
 *
 * This is the source used by tests and by CI (`PROOFGATE_REPO_SOURCE=local-path`).
 * The refs must already be present: the source never fetches and never mutates
 * the working tree, it only reports which refs the worker should diff.
 */
export function createLocalPathRepoSource(options: LocalPathRepoSourceOptions = {}): RepoSource {
  const mapping = options.mapping ?? new Map<string, string>();
  const logger = options.logger;

  return {
    kind: 'local-path',
    async materialize(request: RepoSourceRequest): Promise<MaterializedRepo> {
      const explicit = mapping.get(request.repoFullName);
      const rootDir = explicit ?? (options.reposDir ? path.join(options.reposDir, ...request.repoFullName.split('/')) : null);

      if (!rootDir) {
        throw new RepoSourceError(
          `no local checkout configured for ${request.repoFullName}; set LOCAL_REPOS or LOCAL_REPOS_DIR`,
        );
      }
      if (!fs.existsSync(rootDir)) {
        throw new RepoSourceError(`local checkout does not exist: ${rootDir}`);
      }
      if (git(['rev-parse', '--is-inside-work-tree'], rootDir)?.trim() !== 'true') {
        throw new RepoSourceError(`not a git work tree: ${rootDir}`);
      }

      const headRef = request.commitSha || request.headRef || 'HEAD';
      const baseRef = request.baseSha || request.baseRef || 'HEAD~1';

      const headOk = git(['rev-parse', '--verify', `${headRef}^{commit}`], rootDir) !== null;
      const baseOk = git(['rev-parse', '--verify', `${baseRef}^{commit}`], rootDir) !== null;

      if (!headOk) {
        throw new RepoSourceError(`head ref ${headRef} is not present in ${rootDir}`);
      }

      if (!baseOk) {
        logger?.warn(
          { rootDir, baseRef },
          'base ref is not present locally; falling back to a full scan of the checkout',
        );
        return { rootDir, mode: 'full', baseRef: null, headRef: null, release: async () => undefined };
      }

      return { rootDir, mode: 'range', baseRef, headRef, release: async () => undefined };
    },
  };
}
