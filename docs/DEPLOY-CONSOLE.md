# Deploying the ProofGate console as a public site

**Live:** <https://proofgate-console-ashutosh-4vkj.onrender.com> (Render service
`proofgate-console-ashutosh-4vkj`, free plan, region Frankfurt; Render appended
the `-4vkj` suffix because the plain name was taken). The page asks for the
access token — read the generated `PROOFGATE_CONSOLE_TOKEN` in the service's
**Environment** tab.

The console in the screenshot is the UI over the real analysis engine. It was
built to run on the visitor's own machine (`docs/STATUS.md` — the local console
has no authentication, so it stays on localhost). This runbook deploys the same
UI on a public server, in **hosted mode**.

In hosted mode a visitor can only reach what they brought themselves:

- a folder they upload from their computer, or
- a public repository they paste a link to, which the server clones.

Everything else that reads the machine the console runs on is switched off. The
page itself looks the same: sidebar, Findings / Attack graph / Files / Plain
language / CI snippet / Scan history, the gate verdict and the finding detail.

## What hosted mode changes

| | local console | hosted console |
| --- | --- | --- |
| Access | none (localhost) | a shared access token, exchanged for an `HttpOnly` session cookie |
| Repository field | typed, or found on this machine | read-only; `Choose folder…` / `Choose file…` / `Upload repo…` upload to the server, `List…` shows what this session brought |
| `GET /api/browse`, `POST /api/locate`, `POST /api/decide` | on | off (`404`) |
| `GET /api/tree`, `GET /api/file`, `POST /api/scan`, `POST /api/report` | any directory | only a directory this session uploaded or cloned (`403` otherwise) |
| Saved scans | one store in `~/.proofgate/console-scans` | one store per session, under the OS temp directory |
| Scans | unbounded | one at a time; 30 per session per hour by default |
| Uploads and clones | until the next start | deleted 6 hours after they arrive, and when the session ends |
| `Accept with reason…` | on | off — it writes into the repository, and a public server never writes into a visitor's code |

The engine is unchanged: the same ten rules, the same deterministic CVSS and the
same gate. Hosted mode only decides *whose code* may be read.

## Deploy on Render (blueprint)

`render.console.yaml` in the repository root is the blueprint: one Docker web
service built from `deploy/Dockerfile.console` on the free plan.

1. Push this branch to GitHub (`main`).
2. Render → **New +** → **Blueprint** → pick this repository and branch, and
   point it at `render.console.yaml` (or run
   `render blueprints create --repo https://github.com/<owner>/<repo> --branch main`
   with the Render CLI, then approve it).
3. When the service is live, open **Environment** and copy the generated value of
   `PROOFGATE_CONSOLE_TOKEN`. That is what the page asks for.
4. Open the service URL, paste the token, press **Unlock**, then upload a folder
   or paste a public repository link.

A second way in, without a blueprint: **New +** → **Web Service** → the same
repository → **Runtime: Docker**, `Dockerfile path` `deploy/Dockerfile.console`,
`Docker context` `.`, health check path `/api/health`, and the environment
variables below.

### Environment variables

| Variable | Required | Value |
| --- | --- | --- |
| `PROOFGATE_CONSOLE_HOSTED` | yes | `1` — without it the console starts in local mode and binds `127.0.0.1` |
| `PROOFGATE_CONSOLE_TOKEN` | yes | the shared access token; hosted mode refuses to start without it |
| `HOST` | no | `0.0.0.0` (the image already sets it) |
| `PORT` | no | Render sets it |
| `PROOFGATE_CONSOLE_SCANS_DIR` | no | where per-session scans are kept (default: a directory under the OS temp dir) |
| `PROOFGATE_CONSOLE_MAX_CONCURRENT_SCANS` | no | scans at the same time (default `1`) |
| `PROOFGATE_CONSOLE_SCANS_PER_HOUR` | no | scans per session per hour (default `30`) |
| `PROOFGATE_CONSOLE_RETENTION_HOURS` | no | how long an upload or a clone stays (default `6`) |
| `PROOFGATE_CONSOLE_SESSION_HOURS` | no | how long a session lives (default `24`, the cookie's age) |
| `PROOFGATE_CONSOLE_SWEEP_MINUTES` | no | how often expired uploads, clones and sessions are deleted (default `5`) |

The page states the retention it was started with (`GET /api/meta` carries
`retentionHours`), so the "deleted after N hours" line is the server's number,
not a claim in the markup.

## Run the image anywhere else

```bash
docker build --file deploy/Dockerfile.console --tag proofgate-console:local .
docker run --rm -p 8080:8080 \
  -e PROOFGATE_CONSOLE_HOSTED=1 \
  -e PROOFGATE_CONSOLE_TOKEN=change-me \
  proofgate-console:local
# http://127.0.0.1:8080 — paste change-me to unlock
```

Behind a TLS proxy the session cookie is marked `Secure` when the request
arrives with `X-Forwarded-Proto: https` (Render sends it).

## Point the website at it

Done on the Vercel site: with `PROOFGATE_CONSOLE_URL` set on the project,
`https://proofgate-pi.vercel.app/` answers `307` and sends the visitor here.
`packages/web/src/middleware.ts` holds it — only `/` is redirected, so
`/dashboard`, `/login` and the `/api/**` forward are untouched, and the landing
page stays reachable at `/?home`. Unset the variable and the landing page comes
back. See `docs/DEPLOY-VERCEL.md`.

The console is also a whole site on its own: it serves the page, the script and
the stylesheet and answers its own `/api/**`. To serve it from your own domain,
add the domain to the Render service (**Settings** → **Custom Domains**) instead
of redirecting to the `onrender.com` host.

## Limits

- **Free plan.** The service sleeps after 15 idle minutes, so the first request
  after a pause takes a few seconds. The disk is ephemeral: an upload, a clone
  and a saved scan are gone when the instance restarts.
- **Synchronous scans.** A scan holds the request open; a large repository takes
  as long as the engine needs. One scan runs at a time on the free plan, so a
  second visitor is told to try again in a moment.
- **One token for everyone.** The token is shared: everyone who has it can scan
  and store code on the server until it is rotated. Rotate it in **Environment**
  and redeploy; existing sessions stop working because the cookie is only a
  lookup key in memory.
- **Uploads.** 10 MB per file, 300 MB per upload, 20 000 files, 25 levels deep;
  a file inside `.git`, `.hg`, `.svn`, `node_modules`, `bower_components`,
  `dist`, `build`, `out`, `.next`, `.nuxt`, `target`, `vendor`, `.venv`, `venv`,
  `__pycache__`, `.idea`, `.vscode` or `coverage` is skipped and the status line
  counts how many. An uploaded folder is not a git repository, so `staged diff`
  and `range diff` cannot read a diff from it — the engine falls back to a full
  scan and the status line says so. A cloned repository is a real clone, so
  those modes work there.
- **Clones.** http(s) links to `github.com`, `gitlab.com`, `bitbucket.org`,
  `codeberg.org`, `gitee.com` and `git.sr.ht` only, depth 1, 120 s, 400 MB.
- **Size of the page's own state.** Saved scans are kept per session (50 at
  most, the same store the local console uses) and live under the temp
  directory.

## What was verified

### On the deployed service

`https://proofgate-console-ashutosh-4vkj.onrender.com`, built from `41ed21f0`
(the first build failed because the image did not copy `packages/console/public`
into the build stage — fixed in that commit; the second build was live 57 s after
it started):

- `GET /api/health` → `200 {"ok":true,"service":"proofgate-console","hosted":true}`;
  `GET /api/meta` → `hosted: true`, `authRequired: true`, `retentionHours: 6`;
  `GET /` → `200` without a session.
- `POST /api/scan` and `GET /api/roots` without a session → `401`; a wrong token
  → `401`; the right token → `{"ok":true}` and `pg_console_sid`; `GET /api/browse`,
  `POST /api/locate`, `POST /api/decide` → `404`; a scan of `/etc` → `403`.
- Uploading `benchmarks/fixtures/express-vuln` (16 files, 8 714 bytes) and scanning
  it → `200`, 14 files read, **21 findings** (11 critical, 4 high, 6 medium), gate
  `BLOCK` — the same result as the local console. `GET /api/tree` (16 files),
  `GET /api/file`, `GET /api/history` (1 entry) and `POST /api/report` (SARIF) all
  answered `200`.
- `POST /api/clone` of `https://github.com/octocat/Hello-World` → `200`, 28 files,
  26 661 bytes; `GET /api/roots` then listed the upload and the clone;
  `DELETE /api/session` → `200` and `GET /api/roots` → `401` afterwards.
- In headless Chrome against the deployed URL: the token bar, `List…`, upload →
  scan → findings, Attack graph, Files, Plain language, CI snippet, Scan history
  and a clone from a link all worked, and `Accept with reason…` was not rendered.

### Locally, before the deployment

Hosted mode was exercised against a local instance before the deployment
(`PROOFGATE_CONSOLE_HOSTED=1`, `PORT=4173`):

- The page loads without a session; `/api/scan` and `/api/roots` answer `401`,
  a wrong token answers `401`, the right token sets `pg_console_sid` and
  `/api/meta` then reports `authenticated: true`.
- `/api/browse`, `/api/locate` and `/api/decide` answer `404`; a scan or a tree
  of a directory the session never brought answers `403`.
- Uploading `benchmarks/fixtures/express-vuln` (16 files, 8.5 KB) and scanning it
  returned 21 findings — 11 critical, 4 high, 6 medium — with gate `BLOCK`,
  the same result the local console gives; `GET /api/tree`, `GET /api/file`,
  `POST /api/report` and the session's own history answered `200`.
- Cloning `https://github.com/octocat/Hello-World` returned 30 files and
  registered the clone for that session only.
- In headless Chrome the whole page worked: the token bar, `List…` (empty at
  first, then one upload and one clone), upload → scan → findings, Attack graph,
  Files, Plain language, CI snippet and Scan history; `Accept with reason…` is
  not rendered.
- Sign-out deletes the session's uploads and saved scans; the reaper deletes an
  upload once it is older than the retention window (both are asserted in
  `packages/console/test/hosted.test.ts`).
