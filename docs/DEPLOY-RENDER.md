# Deploying the ProofGate backend on Render

The public site stays on Serverpod Cloud. This is the other half: the real
ProofGate API — Fastify, the analysis engine, the queue workers and the sandbox
verifier — with its Postgres and Redis, on Render.

```
browser ──▶ https://proof-gate.serverpod.space          Serverpod Cloud (Dart front door)
                 │  /api/**  and  /api/gate-proxy/**  forwarded
                 ▼
            https://proofgate-api.onrender.com           Render (Node API + workers)
                 ├── proofgate-db        Render Postgres 16
                 └── proofgate-redis     Render Key Value (Redis)
                 ▲
GitHub ──────────┘  webhooks go straight here: POST /webhooks/github
```

The front door already ships both site exports, so switching it to live mode is
one variable and one deploy — see step 4.

## 1. Create the GitHub App

GitHub → **Settings → Developer settings → GitHub Apps → New GitHub App**.

| Field | Value |
| --- | --- |
| GitHub App name | anything unique, e.g. `proofgate-<your-handle>` |
| Homepage URL | `https://proof-gate.serverpod.space` |
| Callback URL (user authorization) | `https://proof-gate.serverpod.space/api/auth/github/callback` |
| Webhook → Active | ticked |
| Webhook URL | `https://proofgate-api.onrender.com/webhooks/github` (the URL Render gives the service; the front door does not forward webhooks) |
| Webhook secret | generate one and keep it — `GITHUB_WEBHOOK_SECRET` |

Repository permissions:

| Permission | Access | Why |
| --- | --- | --- |
| Contents | Read-only | download the repository tarball for a scan |
| Pull requests | Read-only | read the PR range |
| Checks | Read and write | publish the gate verdict as a check run |
| Issues | Read and write | the idempotent PR comment |
| Metadata | Read-only | required by GitHub |

Subscribe to events: **Pull request**. Then create the app and, on its General
page, note:

- **App ID** → `GITHUB_APP_ID`
- **Client ID** and **Generate a client secret** → `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`
- **Generate a private key** → downloads a `.pem` → `GITHUB_PRIVATE_KEY`

Finally **Install App** on the repository (or repositories) you want gated. The
sign-in sync reads the installations the signed-in user may access, so the
dashboard lists them immediately — no webhook has to arrive first.

## 2. Deploy on Render

`render.yaml` in the repository root is a Render Blueprint: a Docker web service
built from `deploy/Dockerfile.server`, a Postgres 16 database and a Key Value
(Redis) instance, all in `frankfurt` and reachable only over Render's private
network.

Render dashboard → **New +** → **Blueprint** → connect this repository → apply.

It creates:

| Resource | Plan in the blueprint | Notes |
| --- | --- | --- |
| `proofgate-api` | `0.5c-512mb` | Docker, health check `GET /api/health`, migrations run at boot |
| `proofgate-db` | `0.1c-256mb` | Postgres 16, private network only |
| `proofgate-redis` | `256mb` | `noeviction` (the BullMQ queue must not lose keys), private network only |

The plans are the smallest paid ones: a free Postgres instance is deleted after
30 days and a free Key Value instance persists nothing. To try it for free,
change the three `plan:` values in `render.yaml` to `free` before applying — a
free web service also stops after 15 idle minutes, so the first request after a
pause takes a few seconds.

## 3. Add the secrets

The blueprint deliberately does not declare them: an environment variable that
exists but is empty makes the server refuse to boot. In the Render dashboard,
open `proofgate-api` → **Environment** and add:

| Key | Value |
| --- | --- |
| `GITHUB_APP_ID` | the App ID |
| `GITHUB_PRIVATE_KEY` | the whole `.pem`, newlines included (a value with escaped `\n` also works) |
| `GITHUB_CLIENT_ID` | the Client ID |
| `GITHUB_CLIENT_SECRET` | the client secret |
| `GITHUB_WEBHOOK_SECRET` | the webhook secret |

Optional, for real patch synthesis in the verification runner:

| Key | Value |
| --- | --- |
| `PROOFGATE_LLM` | `gemini` |
| `GEMINI_API_KEY` | your key |

Save — Render redeploys the service. `DATABASE_URL`, `REDIS_URL`, `JWT_SECRET`,
`COOKIE_SECURE` and `GITHUB_CALLBACK_URL` come from the blueprint.

Check the logs: `migrations up to date`, then `proofgate-server listening`.

## 4. Point the front door at it

```bash
cd serverpod/proofgate_server
serverpod cloud variable set PROOFGATE_API_URL https://proofgate-api.onrender.com
serverpod cloud deploy --restart --non-interactive --yes
```

The Dart server then reports `"mode":"gateway"` and serves `assets/web-live`,
the export whose pages read the API in the browser. No asset rebuild is needed —
and a restart is enough, because both exports are already uploaded. To go back to
the sample data: `serverpod cloud variable unset PROOFGATE_API_URL --yes`, then
another `--restart`.

## 5. Verify

```bash
curl https://proof-gate.serverpod.space/healthz
# {"ok":true,"service":"proofgate-serverpod","mode":"gateway","site":"live",...}
```

Then, in the browser: **Sign in with GitHub** → the dashboard lists the
installed repositories → open a pull request in one of them → the scan appears,
a check run and a PR comment are published, and *Propose & Verify Fix* streams
its progress from the API.

## What works, and what does not

- **Login, repositories, scans, findings, SARIF, decisions, trends and the
  verification stream** all run against the real API through the front door.
- **Webhooks must reach Render directly.** The front door forwards `/api/**`
  only, so `POST /webhooks/github` goes to the Render URL.
- **Verification needs a provider.** Without `PROOFGATE_LLM` every verification
  job reports `SKIPPED` (no patch can be synthesised) — the UI says so instead
  of pretending.
- **The sandbox is the git worktree one.** Render has no Docker daemon, so
  `packages/verifier` uses its git sandbox; the image installs `git` for it.
- **Both halves can be asleep.** The Serverpod project scales to zero and a free
  Render service spins down, so the first request after a pause is slow.
- **Cloud's edge replaces 5xx bodies.** A gateway `502` from the front door
  comes back as Serverpod's own HTML error page (measured: `502 text/html`,
  2,275 bytes).
- **Unverified here.** The image was never built or run on Render from this
  environment, no GitHub App was created, and no real PR was scanned end to end.
  What *was* verified is the front-door half: the live export, the gateway, the
  OAuth redirect chain, cookies, mutations and SSE against a stand-in API — once
  on the public deployment itself, through a temporary tunnel — see
  `docs/DEPLOY-SERVERPOD.md`.
