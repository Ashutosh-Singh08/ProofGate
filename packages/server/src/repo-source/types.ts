/** Repository materialisation for the PR-scan and verification workers. */
export interface RepoSourceRequest {
  repoFullName: string;
  installationId: number;
  commitSha: string;
  baseSha: string | null;
  headRef: string | null;
  baseRef: string | null;
}

export interface MaterializedRepo {
  rootDir: string;
  /**
   * `range` when both refs exist locally (a real git clone), `full` when the
   * source has no history (a GitHub tarball).
   */
  mode: 'range' | 'full';
  baseRef: string | null;
  headRef: string | null;
  /** Called by the worker when the materialised tree is no longer needed. */
  release(): Promise<void>;
}

export interface RepoSource {
  readonly kind: 'github-tarball' | 'local-path';
  materialize(request: RepoSourceRequest): Promise<MaterializedRepo>;
}
