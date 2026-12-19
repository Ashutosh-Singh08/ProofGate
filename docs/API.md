# ProofGate HTTP API (milestone 7 contract, consumed by milestone 8)

Base URL for local development: `http://127.0.0.1:8080`.
The Next.js dashboard reads this contract through server-side fetches
(`PROOFGATE_API_URL`) — it never talks to Postgres directly.

All JSON responses are UTF-8. Errors use one shape:

```json
{ "error": { "code": "unauthorized|forbidden|not_found|validation|rate_limited|internal", "message": "human readable" } }
```

Authentication is a `pg_session` JWT cookie (HttpOnly, SameSite=Lax) issued by the
GitHub OAuth callback. `Authorization: Bearer <jwt>` is accepted as well.

RBAC roles per repository: `viewer` (read), `reviewer` (read + decisions +
verification + manual scan), `admin` (reviewer + repository configuration).

## Health and metrics

| Method | Path | Response |
| --- | --- | --- |
| `GET` | `/api/health` | `{ "ok": true, "db": "up\|down", "redis": "up\|down", "version": "0.1.0" }` (always 200 unless the process is broken) |
| `GET` | `/metrics` | Prometheus text exposition (`proofgate_*` counters/histograms) |

## Auth

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/auth/github/login` | 302 to GitHub authorize URL; sets a short-lived `pg_oauth_state` cookie |
| `GET` | `/api/auth/github/callback?code&state` | verifies state, exchanges the code, upserts `users`, issues `pg_session`, 302 to `/dashboard` |
| `POST` | `/api/auth/logout` | clears `pg_session` → `204` |
| `GET` | `/api/auth/me` | `{ "id", "username", "avatarUrl" }` or `401` |

## Repositories

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/repos?limit=20&cursor=` | `{ items: [{ id, fullName, role, lastScanAt, lastGateStatus }], nextCursor: string \| null }` (keyset on `created_at DESC, id DESC`) |
| `GET` | `/api/repos/:repoId` | `{ id, fullName, role, config, createdAt }`; `404` when unknown, `403` when the caller is not a member |
| `PATCH` | `/api/repos/:repoId` | admin only — `{ config: ProofGateConfig }` |

## Scans

`ScanSummary`:

```json
{
  "id": "b1c2…", "repoId": "…", "prNumber": 42, "commitSha": "9f2c…",
  "triggerType": "pull_request|manual|installation", "gateStatus": "BLOCK",
  "durationMs": 310, "filesRead": 18, "countBlock": 2, "countWarn": 1,
  "createdAt": "2026-06-01T10:00:00.000Z"
}
```

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/scans?repoId=&limit=20&cursor=` | `{ items: ScanSummary[], nextCursor }` — keyset pagination, stable order `(created_at DESC, id DESC)` |
| `GET` | `/api/scans/:scanId` | `{ scan: ScanSummary, findings: FindingDTO[], warnings: string[] }` |
| `GET` | `/api/scans/:scanId/sarif` | SARIF 2.1.0 (`application/json`) |
| `GET` | `/api/scans/:scanId/comment` | idempotent PR-comment Markdown (`text/markdown`) |
| `POST` | `/api/scans` | reviewer/admin — `{ repoId, prNumber?, commitSha?, baseSha?, headRef?, baseRef? }` → `202 { scanId, status: "queued" }` |
| `GET` | `/api/scans/:scanId/events` | SSE stream of `SSEProgressEvent` (one event per phase change; closes on `done`/`error`) |

`FindingDTO` is the frozen `Finding` from `@proofgate/types` plus two optional
server fields: `verificationStatus?: VerificationStatus | null` and
`patchDiff?: string | null`.

## Verification

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/api/findings/:findingId/verify` | reviewer/admin — enqueues the `FAIL -> PATCH -> PASS` job → `202 { jobId, status: "queued" }` |
| `GET` | `/api/verifications/:jobId` | `{ jobId, scanId, findingId, status: VerificationStatus \| "queued" \| "running" \| "failed", attempts, summary, patchDiff?, exploitTest?, logs: VerificationStepLog[] }` |
| `GET` | `/api/verifications/:jobId/events` | SSE stream for one verification (`phase` in `queued\|exploit\|patch\|verify\|done\|error`) |

## Decision memory

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/repos/:repoId/decisions?status=active\|suspended_drift\|expired\|revoked` | `{ items: DecisionRecord[] }` |
| `POST` | `/api/repos/:repoId/decisions` | reviewer/admin — `{ ruleCwe, filePath, symbolName, astHash, decisionType, rationale, expiresAt? }` → `201 DecisionRecord` |
| `PATCH` | `/api/decisions/:decisionId` | reviewer/admin — `{ status: "active" \| "revoked" }` → `200 DecisionRecord` |

## Trends

`GET /api/trends?repoId=&days=30`

```json
{
  "scansPerDay": [{ "day": "2026-05-30", "block": 2, "warn": 1, "pass": 5 }],
  "latency": { "p50": 240, "p95": 610, "count": 96 },
  "cweDistribution": [{ "cwe": "CWE-89", "count": 14 }],
  "verification": { "verified": 5, "typeAndRescan": 2, "rejected": 3, "failedToReproduce": 1, "passRate": 0.45 }
}
```

## Webhooks

`POST /webhooks/github`

- Verifies `x-hub-signature-256` with `crypto.timingSafeEqual` against
  `GITHUB_WEBHOOK_SECRET`; a missing/invalid signature is `401` and nothing is enqueued.
- Deduplicates PR commits (a newer commit for the same PR supersedes the queued one).
- Rate limits per repository (sliding window); `429` when exceeded.
- Responds `202 { "accepted": true, "scanId": "…" }` before any analysis runs.
