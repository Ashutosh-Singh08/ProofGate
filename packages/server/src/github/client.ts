import { createSign } from 'node:crypto';
import type { Logger } from '../logger';

/** Thrown when a GitHub call is attempted without usable credentials. */
export class GitHubNotConfiguredError extends Error {
  constructor(message = 'GitHub credentials are not configured; set GITHUB_APP_ID + GITHUB_PRIVATE_KEY or GITHUB_TOKEN') {
    super(message);
    this.name = 'GitHubNotConfiguredError';
  }
}

export class GitHubApiError extends Error {
  readonly status: number;
  readonly method: string;
  readonly url: string;
  readonly body: string;

  constructor(input: { status: number; method: string; url: string; body: string }) {
    super(`GitHub ${input.method} ${input.url} failed with ${input.status}: ${input.body.slice(0, 500)}`);
    this.name = 'GitHubApiError';
    this.status = input.status;
    this.method = input.method;
    this.url = input.url;
    this.body = input.body;
  }
}

export interface GitHubClientOptions {
  /** GitHub App id (used to mint installation tokens). */
  appId?: number;
  /** PEM private key of the GitHub App. */
  privateKey?: string;
  /** Static token (PAT / GITHUB_TOKEN) — used when no App is configured. */
  token?: string;
  apiBaseUrl?: string;
  userAgent?: string;
  /** Injected for tests; defaults to the global `fetch`. */
  fetchImpl?: typeof fetch;
  logger?: Logger;
  now?: () => number;
}

export interface RepoRef {
  owner: string;
  repo: string;
}

export interface CheckRunInput extends RepoRef {
  name: string;
  headSha: string;
  status: 'queued' | 'in_progress' | 'completed';
  conclusion?: 'success' | 'failure' | 'neutral' | 'action_required';
  title?: string;
  summary?: string;
  detailsUrl?: string;
  externalId?: string;
}

export interface CheckRunResult {
  id: number;
  htmlUrl: string | null;
}

export interface PrCommentResult {
  commentId: number;
  created: boolean;
  htmlUrl: string | null;
}

export interface InstallationToken {
  token: string;
  expiresAt: string;
}

function base64url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

/**
 * GitHub REST client with an injectable `fetch`.
 *
 * Every method either performs a real HTTP call or throws — there is no code
 * path that reports success without talking to GitHub.
 */
export class GitHubClient {
  private readonly appId: number | undefined;
  private readonly privateKey: string | undefined;
  private readonly staticToken: string | undefined;
  private readonly apiBaseUrl: string;
  private readonly userAgent: string;
  private readonly fetchImpl: typeof fetch;
  private readonly logger: Logger | undefined;
  private readonly now: () => number;
  private readonly installationTokens = new Map<number, { token: string; expiresAtMs: number }>();

  constructor(options: GitHubClientOptions = {}) {
    this.appId = options.appId;
    // Environment variables usually carry the PEM with escaped newlines
    // (`-----BEGIN…-----\nMII…`); signing needs real ones.
    this.privateKey = options.privateKey?.includes('\\n')
      ? options.privateKey.replace(/\\n/g, '\n')
      : options.privateKey;
    this.staticToken = options.token;
    this.apiBaseUrl = (options.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
    this.userAgent = options.userAgent ?? 'proofgate-server';
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.logger = options.logger;
    this.now = options.now ?? Date.now;
  }

  /** `true` only when a real credential is available. */
  get configured(): boolean {
    return Boolean(this.staticToken || (this.appId !== undefined && this.privateKey));
  }

  private ensureConfigured(): void {
    if (!this.configured) throw new GitHubNotConfiguredError();
  }

  /** RS256-signed App JWT (GitHub requires `iss` = app id). */
  private appJwt(): string {
    if (this.appId === undefined || !this.privateKey) throw new GitHubNotConfiguredError();
    const issuedAt = Math.floor(this.now() / 1000) - 60;
    const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const payload = base64url(JSON.stringify({ iat: issuedAt, exp: issuedAt + 9 * 60, iss: String(this.appId) }));
    const signer = createSign('RSA-SHA256');
    signer.update(`${header}.${payload}`);
    signer.end();
    const signature = signer.sign(this.privateKey).toString('base64url');
    return `${header}.${payload}.${signature}`;
  }

  async getInstallationToken(installationId: number): Promise<InstallationToken> {
    this.ensureConfigured();
    if (this.staticToken) {
      return { token: this.staticToken, expiresAt: new Date(this.now() + 3_600_000).toISOString() };
    }

    const cached = this.installationTokens.get(installationId);
    if (cached && cached.expiresAtMs - 60_000 > this.now()) {
      return { token: cached.token, expiresAt: new Date(cached.expiresAtMs).toISOString() };
    }

    const body = await this.request<{ token?: string; expires_at?: string }>({
      method: 'POST',
      path: `/app/installations/${installationId}/access_tokens`,
      token: this.appJwt(),
      accept: 'application/vnd.github+json',
    });

    if (!body || typeof body.token !== 'string' || body.token.length === 0) {
      throw new GitHubApiError({
        status: 502,
        method: 'POST',
        url: `${this.apiBaseUrl}/app/installations/${installationId}/access_tokens`,
        body: 'GitHub did not return an installation token',
      });
    }

    const expiresAtMs = body.expires_at ? Date.parse(body.expires_at) : this.now() + 3_600_000;
    this.installationTokens.set(installationId, { token: body.token, expiresAtMs });
    return { token: body.token, expiresAt: new Date(expiresAtMs).toISOString() };
  }

  private async tokenFor(installationId: number | undefined): Promise<string> {
    this.ensureConfigured();
    if (this.staticToken) return this.staticToken;
    if (installationId === undefined) {
      throw new GitHubNotConfiguredError('an installation id is required to mint a GitHub App token');
    }
    const token = await this.getInstallationToken(installationId);
    return token.token;
  }

  private async request<T>(input: {
    method: string;
    path: string;
    token: string;
    body?: unknown;
    accept?: string;
    raw?: boolean;
  }): Promise<T> {
    const url = `${this.apiBaseUrl}${input.path}`;
    const headers: Record<string, string> = {
      authorization: `Bearer ${input.token}`,
      accept: input.accept ?? 'application/vnd.github+json',
      'user-agent': this.userAgent,
      'x-github-api-version': '2022-11-28',
    };
    const init: RequestInit = { method: input.method, headers };
    if (input.body !== undefined) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(input.body);
    }

    const response = await this.fetchImpl(url, init);
    if (!response.ok) {
      const text = await response.text().catch(() => '');
      this.logger?.warn({ method: input.method, url, status: response.status }, 'github request failed');
      throw new GitHubApiError({ status: response.status, method: input.method, url, body: text });
    }

    if (input.raw) {
      const buffer = Buffer.from(await response.arrayBuffer());
      return buffer as unknown as T;
    }

    const text = await response.text();
    if (text.trim().length === 0) return {} as T;
    return JSON.parse(text) as T;
  }

  async createCheckRun(input: CheckRunInput & { installationId?: number }): Promise<CheckRunResult> {
    const token = await this.tokenFor(input.installationId);
    const body = await this.request<{ id?: number; html_url?: string }>({
      method: 'POST',
      path: `/repos/${input.owner}/${input.repo}/check-runs`,
      token,
      body: {
        name: input.name,
        head_sha: input.headSha,
        status: input.status,
        ...(input.conclusion ? { conclusion: input.conclusion } : {}),
        ...(input.title || input.summary
          ? { output: { title: input.title ?? input.name, summary: input.summary ?? '' } }
          : {}),
        ...(input.detailsUrl ? { details_url: input.detailsUrl } : {}),
        ...(input.externalId ? { external_id: input.externalId } : {}),
      },
    });
    if (typeof body.id !== 'number') {
      throw new GitHubApiError({
        status: 502,
        method: 'POST',
        url: `${this.apiBaseUrl}/repos/${input.owner}/${input.repo}/check-runs`,
        body: 'GitHub did not return a check-run id',
      });
    }
    return { id: body.id, htmlUrl: body.html_url ?? null };
  }

  async updateCheckRun(input: {
    owner: string;
    repo: string;
    checkRunId: number;
    installationId?: number;
    status: CheckRunInput['status'];
    conclusion?: CheckRunInput['conclusion'];
    title?: string;
    summary?: string;
  }): Promise<CheckRunResult> {
    const token = await this.tokenFor(input.installationId);
    const body = await this.request<{ id?: number; html_url?: string }>({
      method: 'PATCH',
      path: `/repos/${input.owner}/${input.repo}/check-runs/${input.checkRunId}`,
      token,
      body: {
        status: input.status,
        ...(input.conclusion ? { conclusion: input.conclusion } : {}),
        ...(input.title || input.summary
          ? { output: { title: input.title ?? 'ProofGate', summary: input.summary ?? '' } }
          : {}),
      },
    });
    return { id: body.id ?? input.checkRunId, htmlUrl: body.html_url ?? null };
  }

  async listIssueComments(input: {
    owner: string;
    repo: string;
    issueNumber: number;
    installationId?: number;
  }): Promise<Array<{ id: number; body: string; html_url?: string }>> {
    const token = await this.tokenFor(input.installationId);
    const body = await this.request<Array<{ id: number; body: string; html_url?: string }>>({
      method: 'GET',
      path: `/repos/${input.owner}/${input.repo}/issues/${input.issueNumber}/comments?per_page=100`,
      token,
    });
    return Array.isArray(body) ? body : [];
  }

  /**
   * Idempotent PR comment: the bot comment is identified by `marker`, so a
   * re-scan updates the existing comment instead of posting a new one.
   */
  async upsertPrComment(input: {
    owner: string;
    repo: string;
    issueNumber: number;
    body: string;
    marker: string;
    installationId?: number;
  }): Promise<PrCommentResult> {
    const token = await this.tokenFor(input.installationId);
    const comments = await this.listIssueComments({ ...input, installationId: input.installationId });
    const existing = comments.find((comment) => typeof comment.body === 'string' && comment.body.includes(input.marker));

    if (existing) {
      const updated = await this.request<{ id?: number; html_url?: string }>({
        method: 'PATCH',
        path: `/repos/${input.owner}/${input.repo}/issues/comments/${existing.id}`,
        token,
        body: { body: input.body },
      });
      return { commentId: updated.id ?? existing.id, created: false, htmlUrl: updated.html_url ?? existing.html_url ?? null };
    }

    const created = await this.request<{ id?: number; html_url?: string }>({
      method: 'POST',
      path: `/repos/${input.owner}/${input.repo}/issues/${input.issueNumber}/comments`,
      token,
      body: { body: input.body },
    });
    if (typeof created.id !== 'number') {
      throw new GitHubApiError({
        status: 502,
        method: 'POST',
        url: `${this.apiBaseUrl}/repos/${input.owner}/${input.repo}/issues/${input.issueNumber}/comments`,
        body: 'GitHub did not return a comment id',
      });
    }
    return { commentId: created.id, created: true, htmlUrl: created.html_url ?? null };
  }

  /** Download a source tarball (gzipped tar) for a ref. */
  async downloadTarball(input: { owner: string; repo: string; ref: string; installationId?: number }): Promise<Buffer> {
    const token = await this.tokenFor(input.installationId);
    return this.request<Buffer>({
      method: 'GET',
      path: `/repos/${input.owner}/${input.repo}/tarball/${encodeURIComponent(input.ref)}`,
      token,
      accept: 'application/vnd.github+json',
      raw: true,
    });
  }

  /** Upload a SARIF report to code scanning (`sarif` must be gzipped + base64). */
  async uploadSarif(input: {
    owner: string;
    repo: string;
    commitSha: string;
    ref: string;
    sarifGzipBase64: string;
    installationId?: number;
  }): Promise<{ id: string }> {
    const token = await this.tokenFor(input.installationId);
    const body = await this.request<{ id?: string }>({
      method: 'POST',
      path: `/repos/${input.owner}/${input.repo}/code-scanning/sarifs`,
      token,
      body: {
        commit_sha: input.commitSha,
        ref: input.ref,
        sarif: input.sarifGzipBase64,
        tool_name: 'ProofGate',
      },
    });
    if (typeof body.id !== 'string') {
      throw new GitHubApiError({
        status: 502,
        method: 'POST',
        url: `${this.apiBaseUrl}/repos/${input.owner}/${input.repo}/code-scanning/sarifs`,
        body: 'GitHub did not return a SARIF upload id',
      });
    }
    return { id: body.id };
  }
}

export function splitFullName(fullName: string): RepoRef {
  const [owner, repo] = fullName.split('/');
  if (!owner || !repo) {
    throw new Error(`not a repository full name: ${fullName}`);
  }
  return { owner, repo };
}
