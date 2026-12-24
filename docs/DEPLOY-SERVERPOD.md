# Deploying ProofGate on Serverpod Cloud

**Live:** <https://proof-gate.serverpod.space/> — Serverpod Cloud project `proof-gate`, region Europe.

This is the deployment the hackathon asks for. It is a real Serverpod Cloud
deployment built from this repository, not a screenshot or a mock.

## What runs there, and why it is a Dart server

Serverpod Cloud runs Dart. ProofGate's engine, API and dashboard are
TypeScript, so the Dart server is the public **front door**, not the gate:

| Path | Answered by |
| --- | --- |
| `/`, `/dashboard`, `/dashboard/memory`, `/dashboard/trends`, `/loading`, `/login` | `assets/web` — a static export of `packages/web` built in demo mode |
| `/api/gate-proxy/**` | recorded answers of the demo API (`assets/demo-api`) |
| `/api/**` (anything else) | `503` with the documented error shape — or forwarded, see below |
| `/healthz` | what the deployment is serving right now |

With the Cloud variable `PROOFGATE_API_URL` set, `/api/**` is forwarded to the
real ProofGate API instead, including `text/event-stream` bodies, and the
recorded answers are not used.

## Layout

```
serverpod/
  pubspec.yaml                     Dart workspace (server + client)
  proofgate_server/
    lib/server.dart                registers /api/**, /healthz and /**
    lib/src/web/site_route.dart    static files, index.html resolution, cache headers
    lib/src/web/api_route.dart     gateway to PROOFGATE_API_URL, or demo snapshots
    lib/src/web/demo_snapshots.dart reads assets/demo-api/manifest.json
    lib/src/web/health_route.dart  /healthz
    assets/web                     the exported site (47 files, 1,844,099 bytes)
    assets/demo-api                20 recorded answers (21 files, 156,622 bytes)
    scloud.yaml                    project: proof-gate
  proofgate_client/                generated client package (no endpoints yet)
scripts/serverpod/build-assets.mjs rebuilds both asset folders
packages/web/scripts/export-demo.mjs       static export of the site
packages/web/scripts/snapshot-demo-api.mjs records the demo proxy answers
```

Nothing in the live application was changed for this: `export-demo.mjs` builds
a **copy** of `packages/web` (`packages/web/.demo-export/`, git-ignored) with
`src/app/api` removed, `force-dynamic` switched to `force-static` and
`output: 'export'`, `trailingSlash: true`. The dashboard keeps calling the
same-origin proxy `/api/gate-proxy/...`; on Cloud the Dart server answers it.

The recorded answers are not re-implemented in Dart. `snapshot-demo-api.mjs`
asks a running demo-mode server for every read route the dashboard uses and
stores status, headers and body; `DemoSnapshots.lookup` sorts the query string
the same way the recorder did, so parameter order does not matter.

## Rebuild the assets

From the repository root, after `pnpm --filter @proofgate/web run build`:

```bash
node scripts/serverpod/build-assets.mjs
```

It exports the site, starts a demo-mode server on port 3199 (or uses
`--demo-url <url>`), records the proxy answers, stops the server and copies both
results into `serverpod/proofgate_server/assets/`. `--api-url <url>` sets the
API base URL the exported `/login` page links to (default
`https://proof-gate.serverpod.space`).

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
serverpod cloud deploy --wet-run --show-files    # what would be uploaded
```

`proofgate_server/.scloudignore` (written by the Cloud CLI) keeps
`config/*.yaml` out of the upload — Cloud manages the server configuration —
and opts the generated protocol files back in.

### Point it at a real API

```bash
serverpod cloud variable set PROOFGATE_API_URL https://your-proofgate-api.example
serverpod cloud deploy --non-interactive --yes
```

`/healthz` then reports `"mode":"gateway"`. Without the variable it reports
`"mode":"demo"`.

### Run it locally

```bash
cd serverpod/proofgate_server
dart run bin/main.dart        # http://localhost:8082
```

## Measured on the live deployment

Deployment `0e867e71-6a55-4121-934d-02026b430cbf`: upload 930 kB, Cloud build
141 s, rollout 108 s, all successful.

| Request | Answer |
| --- | --- |
| `/` | 200 `text/html`, 28,232 bytes, 1.6 s |
| `/dashboard` | 200 `text/html`, 90,612 bytes |
| `/dashboard/memory` | 200 `text/html`, 20,006 bytes |
| `/dashboard/trends` | 200 `text/html`, 41,235 bytes |
| `/loading` | 200 `text/html`, 11,389 bytes |
| `/login` | 200 `text/html`, 12,528 bytes |
| `/healthz` | 200 `{"ok":true,"service":"proofgate-serverpod","mode":"demo","demoAnswers":20,"siteFiles":47}` |
| `/api/gate-proxy/api/scans` | 200 `application/json`, 835 bytes |
| `/api/gate-proxy/api/scans/scan-demo-1/sarif` | 200 `application/sarif+json`, 20,030 bytes |
| `/api/health` | 503 — Cloud's own HTML page, see limits |
| `/nope` | 404 `text/html`, 10,012 bytes (the export's `404.html`) |

A headless Chrome run against the live site (home → click through to the
dashboard → select the second scan → memory, trends, login, loading) made 115
requests, one proxy call (`200 /api/gate-proxy/api/scans/scan-demo-2`), no
failed status, no network failure and no console error. Client-side navigation
from `/` to `/dashboard` worked, and every data page carried the
"Sample data — not your repository" banner.

Locally the same server was checked further: mutations (`POST`, `PUT`,
`PATCH`, `DELETE`) answer `403` with the demo API's read-only message,
non-proxy `/api/**` paths answer `503`, a path that tries to leave the export
(`/..%2f..%2fpackage_config.json`) answers `404`, `HEAD` works, and
`/_next/static/**` is served with `public, max-age=31536000, immutable`.

## Limits — what this deployment is not

- **It shows sample data.** The real ProofGate API (Fastify, Postgres, Redis,
  the analysis engine) is not deployed anywhere public, so the site serves the
  committed demo fixtures with a visible banner, and every mutation is refused
  with `403` rather than faked. Setting `PROOFGATE_API_URL` switches the server
  to gateway mode; that path was exercised locally only, never against a public
  API.
- **Cloud's edge replaces 5xx bodies.** `https://proof-gate.serverpod.space/api/health`
  returns the Dart JSON locally, but live it returns Serverpod's own
  `503 Service Unavailable` HTML page (2,269 bytes). The same will happen to a
  gateway `502` once an upstream is configured.
- **Starter plan, scale to zero.** Compute is small — 256 MB, 0–1 podlets — and
  the project scales to zero, so the first request after an idle period takes a
  few seconds. The Cloud database (small, 1024 MB / 2 GB storage) exists but
  this server does not use it; the trial ends 2027-01-24.
- **No Serverpod endpoints.** The server registers three web routes and no
  `Endpoint` methods, so `proofgate_client` carries only the generated protocol.
- **The engine does not run on Cloud.** Nothing about the gate decision changes:
  findings, severities and gate actions come from the recorded demo answers or
  from the upstream API, never from this server.
- **The assets are committed.** `serverpod/proofgate_server/assets/` (about
  2 MB) is generated output kept in git so a deploy reproduces exactly what is
  live; rebuild it with `scripts/serverpod/build-assets.mjs` after any change to
  `packages/web`.
