# Deploying the ProofGate backend on Render

The real ProofGate API — Fastify, the analysis engine, the queue workers and the
sandbox verifier — with its Postgres and Redis, on Render.

**Live:** <https://proofgate-api-ashutosh-qsen.onrender.com> (service
`proofgate-api-ashutosh-qsen`, free plan, region Frankfurt).

The public site is the Next.js app on Vercel
(<https://proofgate-pi.vercel.app>, see `docs/DEPLOY-VERCEL.md`), which forwards
`/api/**` here.

```
browser ──▶ https://proofgate-pi.vercel.app          Vercel (Next.js)
              │  /api/**  forwarded
              ▼
            https://proofgate-api-ashutosh-qsen.onrender.com   Render (Node API + workers)
              ├── proofgate-db-qsen      Render Postgres 16
              └── proofgate-redis-qsen   Render Key Value (Redis)
              ▲
GitHub ───────┘  webhooks go straight here: POST /webhooks/github
```

## 1. Create the GitHub App

GitHub → **Settings → Developer settings → GitHub Apps → New GitHub App**.

| Field | Value |
| --- | --- |
| GitHub App name | anything unique, e.g. `proofgate-<your-handle>` |
| Homepage URL | `https://proofgate-pi.vercel.app` |
| Callback URL (user authorization) | `https://proofgate-pi.vercel.app/api/auth/github/callback` |
| Webhook → Active | ticked |
| Webhook URL | `https://proofgate-api-ashutosh-qsen.onrender.com/webhooks/github` (the front door does not forward webhooks) |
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

## 2. The blueprint

`render.yaml` in the repository root is the blueprint: a Docker web service built
from `deploy/Dockerfile.server`, a Postgres 16 database and a Key Value (Redis)
instance, all in `frankfurt` and reachable only over Render's private network.

It was applied with the Render CLI (no dashboard needed):

```bash
render login
render workspace set <workspace-id>
render blueprints validate ./render.yaml
render blueprints create --repo https://github.com/Ashutosh-Singh08/ProofGate --branch main --name proofgate
render blueprints approve <blueprint-id> --confirm
```

or in the dashboard: **New + → Blueprint → connect this repository → apply**.
The blueprint syncs on every push to `main`.

| Resource | Name | Plan |
| --- | --- | --- |
| API | `proofgate-api-ashutosh-qsen` | `free` |
| Postgres 16 | `proofgate-db-qsen` | `free` |
| Key Value | `proofgate-redis-qsen` | `free` |

The plans are free because this account has no payment method. To make the
deployment durable, change the three `plan:` values in `render.yaml` to
`0.5c-512mb`, `0.1c-256mb` and `256mb`, and add back
`persistenceMode: journal-snapshot` on the Key Value instance — the free tier
refuses on-disk persistence.

## 3. Add the secrets

The blueprint deliberately does not declare them: an environment variable that
exists but is empty makes the server refuse to boot. In the Render dashboard,
open `proofgate-api-ashutosh-qsen` → **Environment** and add:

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
`COOKIE_SECURE`, `GITHUB_CALLBACK_URL` and `LOG_LEVEL` come from the blueprint.
Check the logs: `migrations up to date`, then `proofgate-server listening`.

## 4. Verify

```bash
curl https://proofgate-api-ashutosh-qsen.onrender.com/api/health
# {"ok":true,"db":"up","redis":"up","version":"0.1.0"}

curl https://proofgate-pi.vercel.app/api/health        # through the front door
```

Then, in the browser at <https://proofgate-pi.vercel.app>: **Sign in with
GitHub** → the dashboard lists the installed repositories → open a pull request
in one of them → the scan appears, a check run and a PR comment are published,
and *Propose & Verify Fix* streams its progress from the API.

## What works, and what does not

- **Login, repositories, scans, findings, SARIF, decisions, trends and the
  verification stream** all run against the real API through the Vercel app.
- **Webhooks must reach Render directly.** The front door forwards `/api/**`
  only, so `POST /webhooks/github` goes to the Render URL.
- **Verification needs a provider.** Without `PROOFGATE_LLM` every verification
  job reports `SKIPPED` (no patch can be synthesised) — the UI says so instead
  of pretending.
- **The sandbox is the git worktree one.** Render has no Docker daemon, so
  `packages/verifier` uses its git sandbox; the image installs `git` for it.
- **Free plans.** The web service stops after 15 idle minutes, so the first
  request after a pause takes a few seconds; the free Postgres instance is
  deleted after 30 days; the free Key Value instance keeps nothing on disk, so
  queued jobs are lost when it restarts.
- **No real PR was scanned end to end yet.** The image was built and runs on
  Render, but no GitHub App exists, so no sign-in, no installation sync and no
  scan have been exercised against the deployed pair.
