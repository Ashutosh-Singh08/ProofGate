# Deploying the ProofGate dashboard on Vercel

The public site: <https://proofgate-pi.vercel.app> — Vercel project `proofgate`
(scope `ashutosh-singh08s-projects`), root directory `packages/web`, framework
Next.js. The API it talks to is on Render: `docs/DEPLOY-RENDER.md`.

**The front page is the console.** With `PROOFGATE_CONSOLE_URL` set, `/` answers
`307` and sends the visitor to the hosted console
(<https://proofgate-console-ashutosh-4vkj.onrender.com>,
`docs/DEPLOY-CONSOLE.md`). Everything else is unchanged: `/dashboard`, `/login`
and the `/api/**` forward behave exactly as before, and the landing page is still
reachable at `/?home`. Unset the variable and the landing page comes back.

## Why the app is deployed as a server, not as a static export

The dashboard and the API must share an origin. The `pg_session` cookie is
HttpOnly and the server-rendered pages read it from the incoming request, so a
sign-in that happens on the API's own host would leave the dashboard signed out.
The Vercel app therefore forwards `/api/**` to the API:

```
browser ──▶ https://proofgate-pi.vercel.app               Vercel (Next.js)
              │  /api/gate-proxy/**   dashboard client components
              │  /api/**              sign-in, OAuth callback, logout
              ▼
            https://proofgate-api-ashutosh-qsen.onrender.com   Render (Node API)
```

| Route | Handler | What it does |
| --- | --- | --- |
| `/api/gate-proxy/**` | `src/app/api/gate-proxy/[...path]/route.ts` | forwards to `PROOFGATE_API_URL`; in demo mode answers from `src/demo/` |
| `/api/**` | `src/app/api/[...path]/route.ts` | forwards everything else; `503` in demo mode |

Both use `src/lib/api-forward.ts`, which forwards the method, query, body and the
`cookie` / `accept` / `content-type` / `authorization` / `accept-language`
headers, and returns the answer unchanged — including `text/event-stream`
bodies, `location` (the `302`s of the OAuth flow belong to the browser, they are
not followed here) and `set-cookie` with any `Domain=` attribute dropped, so the
state cookie and the session cookie belong to the Vercel host.

## Environment

| Key | Value |
| --- | --- |
| `PROOFGATE_API_URL` | `https://proofgate-api-ashutosh-qsen.onrender.com` |
| `PROOFGATE_CONSOLE_URL` | `https://proofgate-console-ashutosh-4vkj.onrender.com` — the front page redirects here; unset to serve the landing page again |
| `PROOFGATE_DEMO` | unset (set to `1` only to serve the committed sample data) |

`PROOFGATE_CONSOLE_URL` is a plain **Config** variable, not a Vercel Secret: the
redirect lives in `src/middleware.ts`, which is built with the app, and a Secret
is not available at build time.

## Deploy

The project is not connected to Git yet, so a deploy is a CLI command from the
repository root (the root directory setting makes Vercel build `packages/web`
while installing from the pnpm workspace root):

```bash
npm i -g vercel
vercel login
vercel link --yes --project proofgate --scope ashutosh-singh08s-projects
vercel deploy --prod --yes
```

Measured: the first deploy uploaded for 69.6 s and built for 48.4 s; later
deploys (warm cache) upload in about 9 s and build in about 33 s. The production
alias is `https://proofgate-pi.vercel.app`.

To let pushes deploy automatically, connect the repository in the dashboard
(Project → Settings → Git → Connect Git Repository) — the root directory
(`packages/web`) and the framework are already set.

## Verified

- `/` answers `307` with `location: https://proofgate-console-ashutosh-4vkj.onrender.com/`;
  `/?home`, `/dashboard`, `/login` answer `200`; an unknown path answers `404`.
  (Before the redirect, `/`, `/dashboard`, `/dashboard/memory`,
  `/dashboard/trends` and `/login` all answered `200`.)
- `/api/health` is forwarded and answers the API's
  `{"ok":true,"db":"up","redis":"up","version":"0.1.0"}`.
- `/api/gate-proxy/api/repos` without a session answers the API's
  `401 {"error":{"code":"unauthorized","message":"no session cookie or bearer token"}}`,
  which is the API's own answer, not a Vercel error page.
- `/api/auth/github/login` currently answers `500`: the API has no GitHub App
  credentials yet (see `docs/DEPLOY-RENDER.md`).

## Limits

- **Sign-in needs the GitHub App.** Until `GITHUB_CLIENT_ID` /
  `GITHUB_CLIENT_SECRET` (and the App ID and private key) are set on the Render
  service, every protected page renders the not-signed-in state.
- **The API sleeps.** Render's free web service stops after 15 idle minutes, so
  the first request after a pause takes a few seconds.
- **Deployment protection.** The project reports `vercel_authentication` in its
  deployment settings; the production alias answered `200` without a login in
  every check made here.
- **The console sleeps too.** The front page now redirects to a Render free
  service, so the first visitor after 15 idle minutes waits a few seconds for it
  to wake up (`docs/DEPLOY-CONSOLE.md`).
- **The project is not connected to Git**, so a change to the redirect is a
  `vercel deploy --prod --yes` from the repository root, not a push.
