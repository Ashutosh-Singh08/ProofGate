/**
 * GitHub OAuth (web application flow) with an injectable `fetch`.
 *
 * Like {@link GitHubClient}, an unconfigured client refuses to run instead of
 * pretending the exchange succeeded.
 */
import type { Logger } from '../logger';

export class OAuthNotConfiguredError extends Error {
  constructor(message = 'GitHub OAuth is not configured; set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET') {
    super(message);
    this.name = 'OAuthNotConfiguredError';
  }
}

export class OAuthError extends Error {
  readonly status: number;
  readonly body: string;

  constructor(status: number, body: string) {
    super(`GitHub OAuth request failed with ${status}: ${body.slice(0, 300)}`);
    this.name = 'OAuthError';
    this.status = status;
    this.body = body;
  }
}

export interface OAuthClientOptions {
  clientId?: string;
  clientSecret?: string;
  oauthBaseUrl?: string;
  apiBaseUrl?: string;
  callbackUrl?: string;
  fetchImpl?: typeof fetch;
  logger?: Logger;
}

export interface GitHubUser {
  id: number;
  login: string;
  avatarUrl: string | null;
}

export class OAuthClient {
  private readonly clientId: string | undefined;
  private readonly clientSecret: string | undefined;
  private readonly oauthBaseUrl: string;
  private readonly apiBaseUrl: string;
  private readonly callbackUrl: string | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly logger: Logger | undefined;

  constructor(options: OAuthClientOptions = {}) {
    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret;
    this.oauthBaseUrl = (options.oauthBaseUrl ?? 'https://github.com').replace(/\/+$/, '');
    this.apiBaseUrl = (options.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
    this.callbackUrl = options.callbackUrl;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.logger = options.logger;
  }

  get configured(): boolean {
    return Boolean(this.clientId && this.clientSecret && this.callbackUrl);
  }

  private ensureConfigured(): void {
    if (!this.clientId || !this.clientSecret) throw new OAuthNotConfiguredError();
    if (!this.callbackUrl) {
      throw new OAuthNotConfiguredError('GITHUB_CALLBACK_URL is not set, so the OAuth redirect_uri is unknown');
    }
  }

  authorizeUrl(state: string): string {
    this.ensureConfigured();
    const params = new URLSearchParams({
      client_id: this.clientId!,
      redirect_uri: this.callbackUrl!,
      state,
      scope: 'read:user user:email',
      allow_signup: 'true',
    });
    return `${this.oauthBaseUrl}/login/oauth/authorize?${params.toString()}`;
  }

  async exchangeCode(code: string): Promise<string> {
    this.ensureConfigured();
    const response = await this.fetchImpl(`${this.oauthBaseUrl}/login/oauth/access_token`, {
      method: 'POST',
      headers: { accept: 'application/json', 'content-type': 'application/json', 'user-agent': 'proofgate-server' },
      body: JSON.stringify({
        client_id: this.clientId,
        client_secret: this.clientSecret,
        code,
        redirect_uri: this.callbackUrl,
      }),
    });

    const text = await response.text();
    if (!response.ok) {
      this.logger?.warn({ status: response.status }, 'github oauth token exchange failed');
      throw new OAuthError(response.status, text);
    }

    let parsed: { access_token?: string; error?: string; error_description?: string };
    try {
      parsed = JSON.parse(text) as typeof parsed;
    } catch {
      throw new OAuthError(502, `token endpoint returned non-JSON: ${text.slice(0, 200)}`);
    }

    if (!parsed.access_token) {
      throw new OAuthError(400, parsed.error_description ?? parsed.error ?? 'no access_token in the OAuth response');
    }
    return parsed.access_token;
  }

  async fetchUser(token: string): Promise<GitHubUser> {
    const response = await this.fetchImpl(`${this.apiBaseUrl}/user`, {
      method: 'GET',
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${token}`,
        'user-agent': 'proofgate-server',
        'x-github-api-version': '2022-11-28',
      },
    });

    const text = await response.text();
    if (!response.ok) {
      this.logger?.warn({ status: response.status }, 'github user lookup failed');
      throw new OAuthError(response.status, text);
    }

    const parsed = JSON.parse(text) as { id?: number; login?: string; avatar_url?: string | null };
    if (typeof parsed.id !== 'number' || typeof parsed.login !== 'string') {
      throw new OAuthError(502, 'GitHub user response had no id/login');
    }
    return { id: parsed.id, login: parsed.login, avatarUrl: parsed.avatar_url ?? null };
  }
}
