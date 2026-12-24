# proofgate_server

The ProofGate server deployed on Serverpod Cloud
(<https://proof-gate.serverpod.space/>, project `proof-gate`).

It is the public front door, not the gate itself. Which of the two static
exports it serves is decided by `PROOFGATE_API_URL`:

| `PROOFGATE_API_URL` | Site | `/api/**` |
| --- | --- | --- |
| unset | `assets/web` — committed sample data with the demo banner | `/api/gate-proxy/**` from `assets/demo-api`; mutations `403`; other paths `503` |
| set | `assets/web-live` — the pages read the real API in the browser | forwarded to that API, redirects and cookies included, `text/event-stream` streamed |

`GET /healthz` reports the mode and the export (`"site":"demo"|"live"`).

Routes: `lib/src/web/site_route.dart` (static files, `index.html` resolution,
cache headers), `lib/src/web/api_route.dart` (gateway or snapshots),
`lib/src/web/health_route.dart`.

## Run it

```bash
dart pub get
dart run bin/main.dart                                   # http://localhost:8082
PROOFGATE_API_URL=http://127.0.0.1:8099 dart run bin/main.dart
```

## Deploy it

```bash
serverpod cloud deploy --non-interactive --yes
```

Rebuild `assets/` first (`node scripts/serverpod/build-assets.mjs` from the
repository root) whenever `packages/web` changes. See
[`docs/DEPLOY-SERVERPOD.md`](../../docs/DEPLOY-SERVERPOD.md) and, for the API it
forwards to, [`docs/DEPLOY-RENDER.md`](../../docs/DEPLOY-RENDER.md).
