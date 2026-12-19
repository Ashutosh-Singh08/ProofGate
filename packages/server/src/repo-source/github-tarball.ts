import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { GitHubClient, splitFullName } from '../github/client';
import type { Logger } from '../logger';
import { extractTarGz } from '../util/tar';
import { RepoSourceError } from './local-path';
import type { MaterializedRepo, RepoSource, RepoSourceRequest } from './types';

export interface GitHubTarballRepoSourceOptions {
  client: GitHubClient;
  /** Parent directory for extracted checkouts. */
  workDir?: string;
  logger?: Logger;
}

/**
 * Real GitHub source: download the head tarball and extract it.
 *
 * A tarball has no history, so the worker cannot compute `git diff base…head`
 * and analyses the extracted tree in full mode. The extraction is turned into a
 * git repository (one commit) when git is available, which is what the
 * verification sandbox needs to create a worktree.
 */
export function createGitHubTarballRepoSource(options: GitHubTarballRepoSourceOptions): RepoSource {
  const logger = options.logger;

  return {
    kind: 'github-tarball',
    async materialize(request: RepoSourceRequest): Promise<MaterializedRepo> {
      const { owner, repo } = splitFullName(request.repoFullName);
      const parent = options.workDir ?? path.join(os.tmpdir(), 'proofgate-repos');
      fs.mkdirSync(parent, { recursive: true });
      const rootDir = fs.mkdtempSync(path.join(parent, 'pg-tarball-'));

      const release = async (): Promise<void> => {
        await fs.promises.rm(rootDir, { recursive: true, force: true });
      };

      try {
        const tarball = await options.client.downloadTarball({
          owner,
          repo,
          ref: request.commitSha,
          installationId: request.installationId,
        });

        const extracted = extractTarGz(tarball, rootDir, { stripComponents: 1 });
        logger?.info({ rootDir, files: extracted.files, bytes: extracted.bytes }, 'extracted github tarball');
      } catch (error) {
        await release();
        throw error;
      }

      // Make the tree a git repository so the verification sandbox can create
      // a worktree from it. Failure is not fatal: verification then honestly
      // reports SKIPPED instead of pretending.
      try {
        execFileSync('git', ['init', '--quiet'], { cwd: rootDir, stdio: 'ignore' });
        execFileSync('git', ['add', '-A'], { cwd: rootDir, stdio: 'ignore' });
        execFileSync(
          'git',
          ['-c', 'user.email=bot@proofgate.invalid', '-c', 'user.name=ProofGate', 'commit', '--quiet', '-m', `proofgate: ${request.commitSha}`],
          { cwd: rootDir, stdio: 'ignore' },
        );
      } catch (error) {
        logger?.warn({ err: error, rootDir }, 'could not initialise a git repository in the extracted tarball');
      }

      if (!fs.existsSync(rootDir)) {
        throw new RepoSourceError(`tarball extraction produced no directory at ${rootDir}`);
      }

      return { rootDir, mode: 'full', baseRef: null, headRef: null, release };
    },
  };
}
