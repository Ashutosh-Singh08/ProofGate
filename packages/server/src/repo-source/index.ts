import type { GitHubClient } from '../github/client';
import type { Logger } from '../logger';
import { parseLocalRepos, type ServerConfig } from '../config';
import { createGitHubTarballRepoSource } from './github-tarball';
import { createLocalPathRepoSource } from './local-path';
import type { RepoSource } from './types';

export * from './types';
export { createLocalPathRepoSource, RepoSourceError } from './local-path';
export { createGitHubTarballRepoSource } from './github-tarball';

export interface RepoSourceFactoryOptions {
  config: ServerConfig;
  github?: GitHubClient;
  logger?: Logger;
}

/**
 * Build the configured {@link RepoSource}.
 *
 * `github-tarball` requires a real GitHub client; when none is configured the
 * source is still built and every `materialize()` call fails loudly via
 * `GitHubNotConfiguredError` — nothing is ever faked.
 */
export function createRepoSource(options: RepoSourceFactoryOptions): RepoSource {
  const { config, logger } = options;

  if (config.REPO_SOURCE === 'local-path') {
    return createLocalPathRepoSource({
      mapping: parseLocalRepos(config.LOCAL_REPOS),
      reposDir: config.LOCAL_REPOS_DIR,
      logger,
    });
  }

  if (!options.github) {
    // Keep the contract (never invent a source), but refuse at call time.
    return {
      kind: 'github-tarball',
      async materialize() {
        throw new Error(
          'REPO_SOURCE=github-tarball requires a configured GitHub App; set GITHUB_APP_ID + GITHUB_PRIVATE_KEY or GITHUB_TOKEN',
        );
      },
    };
  }

  return createGitHubTarballRepoSource({ client: options.github, workDir: config.WORKDIR, logger });
}
