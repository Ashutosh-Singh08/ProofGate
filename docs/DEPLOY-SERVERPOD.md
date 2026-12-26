# Deploying ProofGate on Serverpod Cloud

**Live:** <https://proof-gate.serverpod.space/> — Serverpod Cloud project `proof-gate`, region Europe.

> The deployment that serves the *real* API is Vercel + Render
> (<https://proofgate-pi.vercel.app>, `docs/DEPLOY-VERCEL.md` and
> `docs/DEPLOY-RENDER.md`). This Serverpod front door still serves the committed
> sample data: it can forward `/api/**` to an API when `PROOFGATE_API_URL` is
> set, but the OAuth callback of the GitHub App points at the Vercel app, so
> sign-in works there, not here.

**The console cannot run here.** Serverpod Cloud hosts Serverpod (Dart) apps
built from the project; the console is a Node server that runs the TypeScript
analysis engine, clones with `git` and writes uploads to a temporary directory
(`docs/DEPLOY-CONSOLE.md`). What this deployment can do is point at it: with
`PROOFGATE_CONSOLE_URL` set, `GET /console` answers `302` to the hosted console
(`lib/src/web/console_route.dart`), and without it the route answers `404` and
says that no console is configured. `/` and every other path are untouched.
Deployed: `PROOFGATE_CONSOLE_URL=https://proofgate-console-ashutosh-4vkj.onrender.com`
is set on the project (`serverpod cloud variable set …`), and the deployment of
`033eb0f3` went live — upload 6.1 s, Cloud build 132.3 s, rollout 128.1 s, all
successful.

| Request | Answer |
| --- | --- |
| `/console` | `302` with `location: https://proofgate-console-ashutosh-4vkj.onrender.com` |
| `/` , `/dashboard` | `200 text/html` (the sample-data site, unchanged) |
| `/healthz` | `200 {"ok":true,"service":"proofgate-serverpod","mode":"demo","site":"demo","demoAnswers":20,"siteFiles":47}` |

The Serverpod CLI checks for Flutter before every command, so a deploy needs it
on the `PATH` (`serverpod setup` installs one); the console itself does not.

This is the deployment the hackathon asks for. It is a real Serverpod Cloud
deployment built from this repository, not a screenshot or a mock. The Node half
of the deployment (the real API) lives on Render: `docs/DEPLOY-RENDER.md`.

## What runs there, and why it is a Dart server

Serverpod Cloud runs Dart. ProofGate's engine, API and dashboard are
TypeScript, so the Dart server is the public **front door**, not the gate. It
serves one of two static exports of the dashboard, decided by one variable:

| `PROOFGATE_API_URL` | Site served | `/api/**` |
| --- | --- | --- |
| unset | `assets/web` — committed sample data, "Sample data — not your repository" banner | `/api/gate-proxy/**` answered from `assets/demo-api` (recorded answers); everything else `503`; mutations `403` |
| set | `assets/web-live` — the pages read the real API in the browser | forwarded to that API |

`GET /healthz` reports which one is live:

```json
{"ok":true,"service":"proofgate-serverpod","mode":"demo","site":"demo","demoAnswers":20,"siteFiles":47}
```

## Layout

```
serverpod/
  pubspec.yaml                     Dart workspace (server + client)
  proofgate_server/
    lib/server.dart                picks the export, registers /api/**, /healthz and /**
    lib/src/web/site_route.dart    static files, index.html resolution, cache headers
    lib/src/web/api_route.dart     gateway to PROOFGATE_API_URL, or demo snapshots
    lib/src/web/demo_snapshots.dart reads assets/demo-api/manifest.json
    lib/src/web/health_route.dart  /healthz
    assets/web                     demo export        (47 files, 1,518,256 bytes)
    assets/web-live                live export        (47 files, 1,330,629 bytes)
    assets/demo-api                20 recorded answers (21 files, 156,622 bytes)
    scloud.yaml                    project: proof-gate
  proofgate_client/                generated client package (no endpoints yet)
scripts/serverpod/build-assets.mjs rebuilds the asset folders
packages/web/scripts/export-demo.mjs       static export with sample data
packages/web/scripts/export-live.mjs       static export that reads the API
packages/web/scripts/snapshot-demo-api.mjs records the demo proxy answers
packages/web/scripts/lib/static-export.mjs the shared copy-and-build step
```

Neither export changes the live application: `static-export.mjs` builds a **copy**
of the sources (`.demo-export/` and `.live-export/`, both git-ignored) with
`src/app/api` removed, `force-dynamic` switched to `force-static` and
`output: 'export'`, `trailingSlash: true`.

The live export is built with `NEXT_PUBLIC_PROOFGATE_BROWSER_DATA=1`: a static
page has no server to read the session cookie or the query string, so each page
renders a client component that runs **the same loader** the server-rendered
page runs (`src/lib/loaders.ts`), through the same-origin proxy
`/api/gate-proxy/...`. Everything after the first load — selecting a scan,
pagination, decisions, the verification stream — was already client side.

The recorded demo answers are not re-implemented in Dart: `snapshot-demo-api.mjs`
asks a running demo-mode server for every read route the dashboard uses and
stores status, headers and body; `DemoSnapshots.lookup` sorts the query string
the same way the recorder did.

## Rebuild the assets

From the repository root, after `pnpm --filter @proofgate/web run build`:

```bash
node scripts/serverpod/build-assets.mjs              # both exports + the recording
node scripts/serverpod/build-assets.mjs --only live  # just assets/web-live
node scripts/serverpod/build-assets.mjs --only demo  # just assets/web + assets/demo-api
```

Commit the changed assets — Cloud uploads what the repository contains.

## Deploy

Toolchain used: Dart SDK 3.14.5, Serverpod CLI 4.2.0, Serverpod Cloud CLI 1.7.0.

```bash
cd serverpod/proofgate_server
dart pub get
serverpod cloud auth login                       # once; opens the browser
serverpod cloud deploy --non-interactive --yes   # from the server package
```

Useful companions:

```bash
serverpod cloud project show                     # plan, region, trial
serverpod cloud status deployment show           # upload / build / rollout
serverpod cloud log                              # service logs
serverpod cloud variable list                    # what is set
serverpod cloud deploy --wet-run --show-files    # what would be uploaded
```

`proofgate_server/.scloudignore` (written by the Cloud CLI) keeps
`config/*.yaml` out of the upload — Cloud manages the server configuration —
and opts the generated protocol files back in.

### Point it at a real API

```bash
serverpod cloud variable set PROOFGATE_API_URL https://proofgate-api.onrender.com
serverpod cloud deploy --restart --non-interactive --yes   # a restart is enough; the assets are already uploaded
```

`/healthz` then reports `"mode":"gateway","site":"live"`. Go back to the sample
data with `serverpod cloud variable unset PROOFGATE_API_URL --yes` (the prompt
needs `--yes` when there is no terminal) and another `--restart`.

### Run it locally

```bash
cd serverpod/proofgate_server
dart run bin/main.dart                                   # demo site on :8082
PROOFGATE_API_URL=http://127.0.0.1:8099 dart run bin/main.dart   # live site
```

## The gateway

With an upstream configured, every `/api/**` request is forwarded with the
method, query, body and the `cookie` / `accept` / `content-type` /
`authorization` / `accept-language` headers, and the answer is streamed back —
including `text/event-stream`. What makes the OAuth flow work on the public
host:

- **`location` is forwarded and redirects are not followed.** `/api/auth/github/login`
  answers `302` to GitHub and the callback answers `302` to `/dashboard`; both
  belong to the browser. (Following them inside the server turned the redirect
  into whatever the next hop answered — a real bug, found and fixed.)
- **`set-cookie` is forwarded, with any `Domain=` attribute dropped.** The API
  issues host-only cookies, so the state cookie and the session cookie belong to
  the front door.
- `content-disposition`, `www-authenticate` and `retry-after` are forwarded too;
  every answer carries `cache-control: no-store` and `x-proofgate-demo: 0`.

## Measured

Deployment of `68b1d4d0` (the first one that shipped both exports): upload
1.8 MB, Cloud build 152 s, rollout 132.2 s, all successful. The deployment
before it — `0e867e71-6a55-4121-934d-02026b430cbf`, demo only — was upload
930 kB, Cloud build 141 s, rollout 108 s.

**Live, demo mode** (what is deployed now):

| Request | Answer |
| --- | --- |
| `/`, `/dashboard`, `/dashboard/memory`, `/dashboard/trends`, `/loading`, `/login` | `200 text/html` |
| `/healthz` | `200` `{"ok":true,...,"mode":"demo","site":"demo","demoAnswers":20,"siteFiles":47}` |
| `/api/gate-proxy/api/scans` | `200 application/json`, 835 bytes |
| `/api/gate-proxy/api/scans/scan-demo-1/sarif` | `200 application/sarif+json`, 20,030 bytes |
| `/api/health` | `503` — Cloud's own HTML page, see limits |
| `/nope` | `404 text/html`, 10,012 bytes (the export's `404.html`) |

A headless Chrome run against the live site (home → link click to the dashboard →
select the second scan → memory, trends, login, loading) made 115 requests, one
proxy call (`200 /api/gate-proxy/api/scans/scan-demo-2`), no failed status, no
network failure and no console error; every data page carried the
"Sample data — not your repository" banner.

**Locally, live mode against a stand-in API** (`PROOFGATE_API_URL` pointed at a
throw-away Node server that answers the documented routes; the real API needs
Postgres and Redis, which are not available in this environment):

- `/healthz` → `{"mode":"gateway","site":"live","siteFiles":47}`.
- `/api/auth/github/login` → `302` with `location` and `set-cookie: pg_oauth_state`;
  the callback with the state cookie → `302 /dashboard` and `pg_session`; a wrong
  state → `401`.
- Headless Chrome: sign-in page → the OAuth redirect chain → dashboard with 3
  scans and findings → select the second scan → revoke a decision (`PATCH`, the
  UI reported "Decision … is now revoked") → trends (30 day bars, 10 CWE rows, 3
  SARIF links) → start a verification (`202`), watch the stream render four
  progress events (queued 5 % → exploit 35 % → verify 80 % → done 100 %) and read
  the job. 133 requests, no failed status, no console error.
- Demo mode was re-checked in the same build: all pages `200`, proxy `200`,
  mutation `403`, `/nope` `404`.

**Live mode on the public deployment** (the switch itself, exercised end to end on
`https://proof-gate.serverpod.space`): `PROOFGATE_API_URL` was set to a temporary
Cloudflare tunnel in front of the same stand-in API, the project was restarted,
and `/healthz` answered `{"mode":"gateway","site":"live","demoAnswers":20,"siteFiles":47}`
— the Cloud variable reaches the Dart process and the second export is served.
Then, in headless Chrome against the public URL:

- sign-in page → `/api/auth/github/login` → callback → `/dashboard` with 3 scans
  and findings;
- select the second scan (`200 /api/gate-proxy/api/scans/scan-demo-2`);
- revoke a decision — `PATCH /api/gate-proxy/api/decisions/decision-demo-active`
  answered `200` and the UI reported "Decision decision-demo-active is now revoked.";
- trends: 30 day bars, 10 CWE rows, 3 SARIF links;
- start a verification (`202`), the stream rendered all four progress events
  (queued 5 % → exploit 35 % → verify 80 % → done 100 %) and the job was read.
  134 requests, no failed status, no console error; the only network failure was
  `net::ERR_ABORTED` on the event stream, which is the client closing it after
  the terminal event.

The test tunnel coalesced the four events into a single delivery, so *incremental*
streaming through Cloud's edge is still unproven — what is proven is that a
`text/event-stream` answer survives the front door intact (`chunked`,
`x-accel-buffering: no`). Locally the same gateway delivers the four events as
four separate chunks (273 / 373 / 622 / 917 ms).

With the upstream stopped, `/api/gate-proxy/api/health` answered `502 text/html`,
2,275 bytes — Serverpod's own error page, not the gateway's JSON (see limits).

Afterwards the variable was unset and the project restarted
(deployment `c964f096-febc-476a-9826-78291f23be23`): `/healthz` reports
`"mode":"demo","site":"demo"` again and every measurement in the table above was
repeated with the same result, including `403` on a mutation.

## Limits — what this deployment is not

- **It shows sample data until an API is configured.** The real ProofGate API is
  not deployed anywhere public yet, so the live site serves the committed demo
  fixtures with a visible banner and refuses every mutation with `403` rather
  than faking success. Gateway mode was exercised against a stand-in API only —
  locally, and once on the public deployment through a temporary tunnel — never
  against the real API.
- **Cloud's edge replaces 5xx bodies.** `/api/health` returns the Dart JSON
  locally, but live it returns Serverpod's own `503 Service Unavailable` HTML
  page (2,269 bytes); a gateway `502` comes back the same way (measured:
  `502 text/html`, 2,275 bytes).
- **Webhooks are not proxied.** Only `/api/**` is forwarded; point the GitHub App
  webhook at the API host directly.
- **Starter plan, scale to zero.** Compute is small — 256 MB, 0–1 podlets — and
  the project scales to zero, so the first request after an idle period takes a
  few seconds. The Cloud database (small, 1024 MB / 2 GB storage) exists but
  this server does not use it; the trial ends 2027-01-24.
- **No Serverpod endpoints.** The server registers three web routes and no
  `Endpoint` methods, so `proofgate_client` carries only the generated protocol.
- **The engine does not run on Cloud.** Findings, severities and gate actions
  come from the recorded demo answers or from the upstream API, never from this
  server.
- **The assets are committed.** `serverpod/proofgate_server/assets/` (about
  3.5 MB) is generated output kept in git so a deploy reproduces exactly what is
  live; rebuild it with `scripts/serverpod/build-assets.mjs` after any change to
  `packages/web`.
