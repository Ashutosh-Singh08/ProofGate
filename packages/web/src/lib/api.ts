/**
 * Typed client for the ProofGate HTTP API (`docs/API.md`).
 *
 * Everything here is transport-agnostic: the `fetch` implementation is
 * injected, so the same client is used
 *
 *   - server-side in App Router components (Node `fetch` + the forwarded
 *     `pg_session` cookie),
 *   - in the browser against the same-origin proxy route
 *     (`/api/gate-proxy/...`) that forwards the session cookie, and
 *   - in unit tests with a stub `fetch`.
 *
 * Errors always surface the documented shape
 * `{ error: { code, message } }`; when the server does not send that shape the
 * status code is mapped to the closest documented code.
 */

import type {
  DecisionRecord,
  DecisionType,
  DriftStatus,
  Finding,
  GateStatus,
  ProofGateConfig,
  VerificationStatus,
  VerificationStepLog,
} from '@proofgate/types';

/* ------------------------------------------------------------------ errors */

export const API_ERROR_CODES = [
  'unauthorized',
  'forbidden',
  'not_found',
  'validation',
  'rate_limited',
  'internal',
] as const;

export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

export interface ApiErrorBody {
  error: { code: string; message: string };
}

export function isApiErrorCode(value: unknown): value is ApiErrorCode {
  return typeof value === 'string' && (API_ERROR_CODES as readonly string[]).includes(value);
}

/** Status code -> documented error code, used when the body has no `error`. */
export function defaultCodeForStatus(status: number): ApiErrorCode {
  switch (status) {
    case 400:
    case 409:
    case 422:
      return 'validation';
    case 401:
      return 'unauthorized';
    case 403:
      return 'forbidden';
    case 404:
      return 'not_found';
    case 429:
      return 'rate_limited';
    default:
      return 'internal';
  }
}

export interface ApiErrorInit {
  status: number;
  code: ApiErrorCode;
  message: string;
  url: string;
  kind?: 'http' | 'network';
  rawBody?: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: ApiErrorCode;
  readonly url: string;
  /** `network` means the API could not be reached at all (no HTTP status). */
  readonly kind: 'http' | 'network';
  readonly rawBody: string;

  constructor(init: ApiErrorInit) {
    super(init.message);
    this.name = 'ApiError';
    this.status = init.status;
    this.code = init.code;
    this.url = init.url;
    this.kind = init.kind ?? 'http';
    this.rawBody = init.rawBody ?? '';
  }

  get isUnauthorized(): boolean {
    return this.status === 401 || this.code === 'unauthorized';
  }

  get isUnreachable(): boolean {
    return this.kind === 'network';
  }

  /** The documented `{ error: { code, message } }` body for this failure. */
  toBody(): ApiErrorBody {
    return { error: { code: this.code, message: this.message } };
  }
}

export function isApiError(err: unknown): err is ApiError {
  return err instanceof ApiError;
}

/* ------------------------------------------------------------------ shapes */

export interface HealthResponse {
  ok: boolean;
  db: 'up' | 'down';
  redis: 'up' | 'down';
  version: string;
}

export interface MeResponse {
  id: string;
  username: string;
  avatarUrl: string | null;
}

export type RepoRole = 'viewer' | 'reviewer' | 'admin';

export interface RepoSummary {
  id: string;
  fullName: string;
  role: RepoRole;
  lastScanAt: string | null;
  lastGateStatus: GateStatus | null;
}

export interface RepoListResponse {
  items: RepoSummary[];
  nextCursor: string | null;
}

export interface RepoDetail {
  id: string;
  fullName: string;
  role: RepoRole;
  config: ProofGateConfig;
  createdAt: string;
}

export type ScanTriggerType = 'pull_request' | 'manual' | 'installation';

export interface ScanSummary {
  id: string;
  repoId: string;
  prNumber: number | null;
  commitSha: string;
  triggerType: ScanTriggerType;
  gateStatus: GateStatus;
  durationMs: number;
  filesRead: number;
  countBlock: number;
  countWarn: number;
  createdAt: string;
}

export interface ScanListResponse {
  items: ScanSummary[];
  nextCursor: string | null;
}

/** Frozen `Finding` plus the two optional server-side fields. */
export type FindingDTO = Finding & {
  verificationStatus?: VerificationStatus | null;
  patchDiff?: string | null;
};

export interface ScanDetailResponse {
  scan: ScanSummary;
  findings: FindingDTO[];
  warnings: string[];
}

export interface CreateScanBody {
  repoId: string;
  prNumber?: number;
  commitSha?: string;
  baseSha?: string;
  headRef?: string;
  baseRef?: string;
}

export interface CreateScanResponse {
  scanId: string;
  status: string;
}

export interface DecisionListResponse {
  items: DecisionRecord[];
}

export interface CreateDecisionBody {
  ruleCwe: string;
  filePath: string;
  symbolName: string;
  astHash: string;
  decisionType: DecisionType;
  rationale: string;
  expiresAt?: string | null;
}

export type PatchDecisionStatus = 'active' | 'revoked';

export interface ScansPerDayPoint {
  day: string;
  block: number;
  warn: number;
  pass: number;
}

export interface LatencySummary {
  p50: number;
  p95: number;
  count: number;
}

export interface CweCount {
  cwe: string;
  count: number;
}

export interface VerificationTrend {
  verified: number;
  typeAndRescan: number;
  rejected: number;
  failedToReproduce: number;
  passRate: number;
}

export interface TrendsResponse {
  scansPerDay: ScansPerDayPoint[];
  latency: LatencySummary;
  cweDistribution: CweCount[];
  verification: VerificationTrend;
}

export interface StartVerificationResponse {
  jobId: string;
  status: string;
}

export type VerificationJobStatus = VerificationStatus | 'queued' | 'running' | 'failed';

export interface VerificationJob {
  jobId: string;
  scanId: string;
  findingId: string;
  status: VerificationJobStatus;
  attempts: number;
  summary: string;
  patchDiff?: string;
  exploitTest?: string;
  logs: VerificationStepLog[];
}

/* -------------------------------------------------------------- url helpers */

export type QueryValue = string | number | boolean | undefined | null;
export type Query = Record<string, QueryValue>;

/**
 * Serialise query parameters in insertion order, dropping `undefined`, `null`
 * and empty strings (an empty `cursor` means "first page").
 */
export function buildQuery(query?: Query): string {
  if (!query) return '';
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue;
    params.append(key, String(value));
  }
  const search = params.toString();
  return search ? `?${search}` : '';
}

/** `baseUrl` + documented path (`/api/...`), no double slashes. */
export function buildUrl(baseUrl: string, path: string, query?: Query): string {
  const base = baseUrl.replace(/\/+$/, '');
  const suffix = path.startsWith('/') ? path : `/${path}`;
  return `${base}${suffix}${buildQuery(query)}`;
}

export function encodePathSegment(value: string): string {
  return encodeURIComponent(value);
}

/* ------------------------------------------------------------------ client */

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ApiClientOptions {
  /** API origin (server side) or same-origin proxy prefix (browser). */
  baseUrl: string;
  /** Injected for tests / to control caching. Defaults to global `fetch`. */
  fetch?: FetchLike;
  /** Raw `Cookie` header forwarded to the API (the `pg_session` JWT). */
  cookie?: string;
  /** Extra headers merged into every request. */
  headers?: Record<string, string>;
  /** Abort every request after this many milliseconds. */
  timeoutMs?: number;
  /** `Authorization: Bearer <jwt>` alternative to the cookie. */
  bearerToken?: string;
}

export interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export interface ApiClient {
  readonly baseUrl: string;
  request<T>(method: string, path: string, options?: RequestOptions): Promise<T>;
  health(): Promise<HealthResponse>;
  me(): Promise<MeResponse>;
  listRepos(params?: { limit?: number; cursor?: string }): Promise<RepoListResponse>;
  getRepo(repoId: string): Promise<RepoDetail>;
  listScans(params?: { repoId?: string; limit?: number; cursor?: string }): Promise<ScanListResponse>;
  getScan(scanId: string): Promise<ScanDetailResponse>;
  createScan(body: CreateScanBody): Promise<CreateScanResponse>;
  scanSarifUrl(scanId: string): string;
  scanEventsUrl(scanId: string): string;
  listDecisions(repoId: string, status?: DriftStatus): Promise<DecisionListResponse>;
  createDecision(repoId: string, body: CreateDecisionBody): Promise<DecisionRecord>;
  patchDecision(decisionId: string, status: PatchDecisionStatus): Promise<DecisionRecord>;
  getTrends(params?: { repoId?: string; days?: number }): Promise<TrendsResponse>;
  startVerification(findingId: string): Promise<StartVerificationResponse>;
  getVerification(jobId: string): Promise<VerificationJob>;
  verificationEventsUrl(jobId: string): string;
}

function parseErrorBody(text: string): { code?: string; message?: string } {
  if (!text) return {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === 'object') {
      const record = parsed as Record<string, unknown>;
      const error = record.error;
      if (error && typeof error === 'object') {
        const e = error as Record<string, unknown>;
        return {
          code: typeof e.code === 'string' ? e.code : undefined,
          message: typeof e.message === 'string' ? e.message : undefined,
        };
      }
      if (typeof record.message === 'string') return { message: record.message };
    }
  } catch {
    /* not JSON — surface the raw text instead of guessing */
  }
  return { message: text.slice(0, 300) };
}

/** Turn a non-2xx `Response` into an `ApiError`, preferring the documented body. */
export async function toApiError(res: Response, url: string): Promise<ApiError> {
  let text = '';
  try {
    text = await res.text();
  } catch {
    /* body already consumed or unreadable */
  }
  const parsed = parseErrorBody(text);
  const code = isApiErrorCode(parsed.code) ? parsed.code : defaultCodeForStatus(res.status);
  const message =
    parsed.message && parsed.message.trim().length > 0
      ? parsed.message
      : res.statusText && res.statusText.trim().length > 0
        ? `${res.status} ${res.statusText}`
        : `HTTP ${res.status}`;
  return new ApiError({ status: res.status, code, message, url, kind: 'http', rawBody: text });
}

export function createApiClient(options: ApiClientOptions): ApiClient {
  const fetchImpl: FetchLike = options.fetch ?? ((input, init) => fetch(input, init));
  const timeoutMs = options.timeoutMs;

  async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    const url = buildUrl(options.baseUrl, path, opts.query);
    const headers: Record<string, string> = {
      accept: 'application/json',
      ...(options.headers ?? {}),
      ...(opts.headers ?? {}),
    };
    if (options.cookie) headers.cookie = options.cookie;
    if (options.bearerToken) headers.authorization = `Bearer ${options.bearerToken}`;
    const hasBody = opts.body !== undefined;
    if (hasBody) headers['content-type'] = 'application/json';

    const timeoutSignal = timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined;
    const signal =
      opts.signal && timeoutSignal
        ? AbortSignal.any([opts.signal, timeoutSignal])
        : (opts.signal ?? timeoutSignal);

    let res: Response;
    try {
      res = await fetchImpl(url, {
        method,
        headers,
        body: hasBody ? JSON.stringify(opts.body) : undefined,
        signal,
        cache: 'no-store',
      });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new ApiError({
        status: 0,
        code: 'internal',
        kind: 'network',
        url,
        message: `ProofGate API unreachable at ${options.baseUrl || url}: ${detail}`,
      });
    }

    if (!res.ok) throw await toApiError(res, url);

    if (res.status === 204) return undefined as T;
    const text = await res.text();
    if (!text) return undefined as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new ApiError({
        status: res.status,
        code: 'internal',
        url,
        kind: 'http',
        rawBody: text,
        message: 'ProofGate API returned a non-JSON body',
      });
    }
  }

  const seg = encodePathSegment;

  return {
    baseUrl: options.baseUrl,
    request,
    health: () => request<HealthResponse>('GET', '/api/health'),
    me: () => request<MeResponse>('GET', '/api/auth/me'),
    listRepos: (params = {}) =>
      request<RepoListResponse>('GET', '/api/repos', {
        query: { limit: params.limit, cursor: params.cursor },
      }),
    getRepo: (repoId) => request<RepoDetail>('GET', `/api/repos/${seg(repoId)}`),
    listScans: (params = {}) =>
      request<ScanListResponse>('GET', '/api/scans', {
        query: { repoId: params.repoId, limit: params.limit, cursor: params.cursor },
      }),
    getScan: (scanId) => request<ScanDetailResponse>('GET', `/api/scans/${seg(scanId)}`),
    createScan: (body) => request<CreateScanResponse>('POST', '/api/scans', { body }),
    scanSarifUrl: (scanId) => buildUrl(options.baseUrl, `/api/scans/${seg(scanId)}/sarif`),
    scanEventsUrl: (scanId) => buildUrl(options.baseUrl, `/api/scans/${seg(scanId)}/events`),
    listDecisions: (repoId, status) =>
      request<DecisionListResponse>('GET', `/api/repos/${seg(repoId)}/decisions`, {
        query: { status },
      }),
    createDecision: (repoId, body) =>
      request<DecisionRecord>('POST', `/api/repos/${seg(repoId)}/decisions`, { body }),
    patchDecision: (decisionId, status) =>
      request<DecisionRecord>('PATCH', `/api/decisions/${seg(decisionId)}`, { body: { status } }),
    getTrends: (params = {}) =>
      request<TrendsResponse>('GET', '/api/trends', {
        query: { repoId: params.repoId, days: params.days },
      }),
    startVerification: (findingId) =>
      request<StartVerificationResponse>('POST', `/api/findings/${seg(findingId)}/verify`),
    getVerification: (jobId) =>
      request<VerificationJob>('GET', `/api/verifications/${seg(jobId)}`),
    verificationEventsUrl: (jobId) =>
      buildUrl(options.baseUrl, `/api/verifications/${seg(jobId)}/events`),
  };
}

/** Config for the server-side client, shared by pages and the proxy route. */
export const DEFAULT_API_URL = 'http://127.0.0.1:8080';

/** The only environment variables this package reads. */
export interface ProofGateEnv {
  PROOFGATE_API_URL?: string;
  PROOFGATE_DEMO?: string;
  [key: string]: string | undefined;
}

export function resolveApiUrl(env: ProofGateEnv = process.env): string {
  const raw = env.PROOFGATE_API_URL;
  return raw && raw.trim().length > 0 ? raw.trim().replace(/\/+$/, '') : DEFAULT_API_URL;
}

/** `true` when the committed sample data must be shown instead of the API. */
export function isDemoEnabled(env: ProofGateEnv = process.env): boolean {
  return env.PROOFGATE_DEMO === '1';
}
