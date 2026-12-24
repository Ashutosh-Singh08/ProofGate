# proofgate_server

The ProofGate server deployed on Serverpod Cloud
(<https://proof-gate.serverpod.space/>, project `proof-gate`).

It is the public front door, not the gate itself:

- `assets/web` — the dashboard as a static export built in demo mode
  (`packages/web/scripts/export-demo.mjs`), served by `lib/src/web/site_route.dart`;
- `assets/demo-api` — recorded answers of the demo API
  (`packages/web/scripts/snapshot-demo-api.mjs`), served for
  `/api/gate-proxy/**` by `lib/src/web/api_route.dart`;
- `PROOFGATE_API_URL` — when set, `/api/**` is forwarded to the real ProofGate
  API instead and the recorded answers are not used;
- `GET /healthz` — `mode`, the number of recorded answers and the number of
  site files.

Mutations are refused with `403` in demo mode, a non-proxy `/api/**` path
answers `503` when no upstream is configured, and a path that would leave
`assets/web` answers `404`.

## Run it

```bash
dart pub get
dart run bin/main.dart      # http://localhost:8082
```

## Deploy it

```bash
serverpod cloud deploy --non-interactive --yes
```

Rebuild `assets/` first (`node scripts/serverpod/build-assets.mjs` from the
repository root) whenever `packages/web` changes. See
[`docs/DEPLOY-SERVERPOD.md`](../../docs/DEPLOY-SERVERPOD.md).
