# Deployment artefacts (milestone 9)

What is in this directory:

| File | Purpose |
| --- | --- |
| `Dockerfile.server` | Multi-stage build of the pnpm workspace → slim runtime image for `@proofgate/server` (Fastify API, queue workers, outbox relay). Non-root user, migrations through the entrypoint flag `--migrate-only`. |
| `Dockerfile.web` | Multi-stage build of `packages/web` (Next.js) using **standalone** output. |
| `compose.prod.yml` | `web` + `server` + `postgres:16-alpine` + `redis:7-alpine`, healthchecks, named volumes, plus a one-shot `migrate` service. |
| `.env.example` | Every environment variable the stack reads, with the honest default (`unset`) for optional ones. |

## What was actually verified here, and what was not

**Verified in this repository** (exact commands and output are in the milestone
report):

- `docker build --file deploy/Dockerfile.server --tag proofgate-server:local .`
  — the image builds from the workspace sources (`pnpm install --frozen-lockfile`
  → `tsc -b` → production dependency layer → runtime).
- `docker build --file deploy/Dockerfile.web --tag proofgate-web:local .`
  — the Next.js standalone image builds.
- `docker compose -f deploy/compose.prod.yml --env-file <file> config`
  — the compose file parses and resolves (validated with throw-away values).
- The server image was started against a **locally started `postgres:16-alpine`
  container** on a private docker network and
  `proofgate-server:local --migrate-only` applied `001_init.sql` and exited
  cleanly; the resulting schema was listed with `psql`. The container runs as
  `uid=1000(node)`.

**NOT verified / NOT deployed:**

- **Nothing was deployed.** This environment has no cloud account, no VM, no
  container registry and no DNS/TLS certificates, so no image was pushed
  anywhere and no stack runs against a real host.
- The full compose stack was **not** brought up: `server` and `web` were never
  started together with `redis`, no GitHub App / LLM secret exists here, and
  the web container was never pointed at a running API. Only the migration path
  against a temporary Postgres was exercised.
- No image was scanned for CVEs, signed or pushed.
- No TLS termination, ingress, secrets manager or backup strategy is defined
  here.

Everything below is a runbook for someone who *does* have a host and secrets.

## Build

From the repository root (the Docker build context must contain the workspace
manifests and `pnpm-lock.yaml`):

```bash
docker build --file deploy/Dockerfile.server --tag proofgate-server:local .
docker build --file deploy/Dockerfile.web    --tag proofgate-web:local .
```

Both Dockerfiles install with `pnpm install --frozen-lockfile --ignore-scripts`;
a lockfile that does not match the workspace manifests fails the build.

`Dockerfile.web` patches `packages/web/next.config.mjs` **inside the image**
(adds `output: 'standalone'` and `outputFileTracingRoot: '/app'`) because the
repository keeps that file dev/prod neutral; the working tree is never touched,
and the build fails if the patch does not apply.

## Run

```bash
cp deploy/.env.example .env     # fill in real values, never commit it
docker compose -f deploy/compose.prod.yml --env-file .env config   # validate
docker compose -f deploy/compose.prod.yml --env-file .env build
docker compose -f deploy/compose.prod.yml --env-file .env run --rm migrate
docker compose -f deploy/compose.prod.yml --env-file .env up -d
```

`migrate` runs the server image with `--migrate-only`: migrations are applied
inside an advisory lock and the container exits (see
`packages/server/src/db/migrate.ts`). The `server` image's entrypoint is
`node packages/server/dist/bin.js`, so the same flag works with plain docker:
`docker run --rm --env-file .env proofgate-server:local --migrate-only`.

Health: `server` exposes `GET /api/health`, which always answers `200` and
reports `db` / `redis` as `up`/`down`; `web` answers `GET /`.

## Environment

Read by `packages/server/src/config.ts` (zod-validated) unless noted.

| Variable | Required | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | yes | Postgres connection string (`postgres://user:pass@postgres:5432/proofgate`). |
| `REDIS_URL` | yes (compose default `redis://redis:6379`) | Redis for BullMQ, dedup, rate limit, pub/sub. |
| `JWT_SECRET` | yes (**≥ 16 chars**) | Signs the `pg_session` cookie. **This is the PRD's `SESSION_SECRET`** — the server calls it `JWT_SECRET`; set both names to the same value if you also run something that expects `SESSION_SECRET`. |
| `SESSION_TTL_SECONDS` | no (`604800`) | Session cookie lifetime. |
| `COOKIE_SECURE` | no (`true`) | `Secure` attribute on the session cookie (keep `true` behind TLS). |
| `DASHBOARD_URL` | no (`/dashboard`) | Where the OAuth callback redirects. |
| `CORS_ORIGIN` | no | Comma-separated browser origins; unset/empty = no CORS. |
| `GITHUB_APP_ID` | no | GitHub App id (number). |
| `GITHUB_PRIVATE_KEY` | no | GitHub App private key (PEM). |
| `GITHUB_WEBHOOK_SECRET` | no | HMAC secret for webhook delivery. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | no | OAuth login. |
| `GITHUB_CALLBACK_URL` | no | Public OAuth callback URL. |
| `GITHUB_TOKEN` | no | Static token instead of an App (short-cut for local tests). |
| `PROOFGATE_LLM` | no (`disabled`) | `disabled` \| `ollama` \| `gemini` — used by the sandbox worker through `@proofgate/verifier`. |
| `GEMINI_API_KEY` | only with `PROOFGATE_LLM=gemini` | Gemini API key. |
| `VERIFY_TIMEOUT_MS` | no (`15000`) | Per-command sandbox timeout for verification jobs. |
| `RUN_WORKERS` | no (`true`) | Run the BullMQ workers + outbox relay in this process. |
| `WORKER_CONCURRENCY` | no (`2`) | PR-scan worker concurrency. |
| `LOG_LEVEL` | no (`info`) | pino level. |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | password required | Postgres container bootstrap. |
| `PROOFGATE_API_URL` | web (`http://server:8080`) | Read by `packages/web/src/lib/api.ts`; the dashboard proxies to it server-side (the session cookie is HttpOnly). |
| `PROOFGATE_DEMO` | web (`0`) | `1` serves the committed demo data instead of the API. |
| `SERVER_PORT` / `WEB_PORT` | no (`8080` / `3000`) | Published host ports. |

Optional variables are **omitted**, never set to `""`: the server validates its
environment with zod and an empty string is rejected exactly like a bad value.

## Operational notes

- The server image runs as the unprivileged `node` user (uid 1000) and writes
  only to `/app/.proofgate/server` (`WORKDIR`).
- The sandbox worker in `packages/server` uses `@proofgate/verifier`. Running
  verifications **inside** a container from a container requires the docker
  socket; that is deliberately *not* mounted here, so the Docker sandbox is not
  available to this compose stack unless you add it deliberately
  (`DockerSandbox.available()` returns `{ ok: false, reason }` and the job is
  skipped with that reason — it never pretends to have verified).
- Postgres and Redis data live in the named volumes `proofgate_pgdata` and
  `proofgate_redisdata`; back them up before anything that recreates volumes.
