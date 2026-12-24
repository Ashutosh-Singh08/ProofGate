# ProofGate on Serverpod Cloud

The Serverpod Cloud deployment of ProofGate: <https://proof-gate.serverpod.space/>
(project `proof-gate`). The Node API behind it is deployed separately —
[`docs/DEPLOY-RENDER.md`](../docs/DEPLOY-RENDER.md).

Serverpod Cloud runs Dart and ProofGate is TypeScript, so this workspace holds
the Dart server that is the public front door. It serves the dashboard as a
static export and either answers the site's same-origin `/api/gate-proxy/**`
calls from recorded demo answers, or forwards `/api/**` to the real ProofGate
API when `PROOFGATE_API_URL` is set.

| Package | What it is |
| --- | --- |
| `proofgate_server` | the deployed server: `lib/src/web/*` routes, `assets/web` (demo export), `assets/web-live` (live export), `assets/demo-api`, `scloud.yaml` |
| `proofgate_client` | the generated client package; the server registers no endpoints, so it holds only the protocol |

## Run it locally

```bash
cd serverpod/proofgate_server
dart pub get
dart run bin/main.dart                                   # demo site, http://localhost:8082
PROOFGATE_API_URL=http://127.0.0.1:8099 dart run bin/main.dart   # live site against an API
```

## Rebuild the shipped assets

From the repository root, after a production build of `packages/web`:

```bash
node scripts/serverpod/build-assets.mjs             # both exports + the recorded answers
node scripts/serverpod/build-assets.mjs --only live # just assets/web-live
```

## Deploy

```bash
cd serverpod/proofgate_server
serverpod cloud auth login
serverpod cloud deploy --non-interactive --yes
```

The full procedure, the measured results and the limits are in
[`docs/DEPLOY-SERVERPOD.md`](../docs/DEPLOY-SERVERPOD.md).
