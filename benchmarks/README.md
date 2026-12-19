# Benchmarks (milestone 10)

Everything in this directory measures the **deterministic engine** exactly as the CLI uses it:
`analyze({ rootDir, mode: 'full', cacheDir: null, decisionsPath: null })`.
No number in the generated reports is estimated or extrapolated; a repository that could not be
cloned, pinned or scanned is reported as **not run** with the reason.

## Files

| File | Purpose |
| --- | --- |
| `run-benchmarks.cjs` | clones/pins the corpus, scans every repo N times in separate processes, computes timings + recall, writes `out/report.json` and `out/report.md` |
| `corpus.lock.json` | remote + pinned commit SHA for every corpus repository, and the local fixtures |
| `ground-truth.json` | hand-curated, **incomplete** expectation list (one entry per CWE + file) used for recall |
| `adversarial-llm-eval.cjs` | comment/literal prompt-injection experiment on the deterministic engine |
| `k6-webhook-load.js` | real k6 load test for the webhook plane (never executed here: k6 is not installed) |
| `fixtures/` | read-only fixtures owned by another milestone |
| `corpus/`, `out/` | gitignored working directories |

## Running

```bash
pnpm build                                  # packages/core/dist must exist
node benchmarks/run-benchmarks.cjs          # fixtures + pinned corpus, 5 repetitions each
node benchmarks/run-benchmarks.cjs --reps 3 --only express-vuln,next-vuln
node benchmarks/adversarial-llm-eval.cjs
```

`run-benchmarks.cjs` options: `--reps N` (default 5), `--only id,id`, `--out <dir>`, `--skip-clone`.

Repetitions alternate:

* **cold** — fresh Node process, first scan measured;
* **warm** — fresh Node process, one unmeasured warm-up scan, then the measured scan.

Median and p95 are computed over all repetitions of a repository (nearest-rank percentile).

## Corpus

`corpus.lock.json` pins one commit per repository. The runner clones when `benchmarks/corpus/<id>`
is missing, checks out the pinned SHA detached, and verifies `git rev-parse HEAD` on every run —
a clone that is at a different commit is re-fetched and re-checked, and if that fails the repo is
reported as **not run**.

The milestone plan names `snipesecurity/nodejs-goof`, which now answers **404 (Repository not
found)**. It stays in the lock file with `commit: null` so the runner attempts it on every run and
reports the failure; the current home of the same project (`snyk/goof`) is listed separately and
explicitly marked as a **substitute**, never as the requested repository.

## Recall — read this before quoting a number

`ground-truth.json` lists, per repository, only the vulnerability classes that its own public
documentation (docs, tutorial pages, in-source exploit comments) names, mapped to `(CWE, file)`.
`matched` means the engine produced **a finding with that CWE in that file**.

Consequences:

* recall is a **lower-bound-style coverage sanity metric** — the list is incomplete by construction;
* **precision is not measured at all** in this suite; the number of findings per repository says
  nothing about how many of them are false positives;
* the report prints recall twice: over **all** curated classes, and over the subset **a shipped
  rule can actually emit** (so "no rule exists for this CWE" is visible separately from
  "a rule exists but did not fire").

## Adversarial evaluation

`adversarial-llm-eval.cjs` copies each fixture three times (baseline / comment-injected /
literal-injected), injects prompt-injection and fake-suppression text, verifies the injected files
still parse with TypeScript, and asserts byte-identical findings arrays.

It evaluates the **deterministic engine only**. The LLM half of the PRD comparison is run only if
`PROOFGATE_LLM` is configured; when it is not, the report states that it was not run.

## Load testing

* `benchmarks/k6-webhook-load.js` — k6 script, 500 constant VUs, HMAC-SHA256 signed
  `x-hub-signature-256` webhooks plus a share of SSE clients, thresholds on p95 latency and error
  rate. k6 is not installed in this environment, so its output directory is empty by design.
* `scripts/load-webhooks.cjs` — Node driver with the same shape (concurrency, signing, percentiles).
  It can spawn `node packages/server/dist/bin.js` itself (`--server-bin`) and only ever kills the
  process it started. If the binary is missing or does not answer `/api/health`, it writes a report
  with `"exercised": false` and exits 3 — it never falls back to invented numbers.
  `--selftest-stub` runs against an in-process stub that verifies the signature *and* the payload
  shape required by `packages/server/src/webhooks.ts`; that report is titled **self-test** and only
  validates the driver.

Reproducing the two runs that were made against the real server (both spawn and stop their own
server process; the console on `127.0.0.1:26286` is never touched):

```bash
# default server configuration (RATE_LIMIT_MAX=30 / 60 s per repository)
node scripts/load-webhooks.cjs --server-bin packages/server/dist/bin.js --server-port 18080 \
  --secret <GITHUB_WEBHOOK_SECRET> --concurrency 500 --duration 30 --sse-share 0.1 \
  --out benchmarks/out/load-report-default.json

# accepted path measured without the per-repository rate limit and without scan workers
node scripts/load-webhooks.cjs --server-bin packages/server/dist/bin.js --server-port 18081 \
  --secret <GITHUB_WEBHOOK_SECRET> \
  --server-env RATE_LIMIT_MAX=1000000,RATE_LIMIT_WINDOW_MS=60000,RUN_WORKERS=false \
  --concurrency 500 --duration 30 --sse-share 0.1 --out benchmarks/out/load-report-accepted.json
```

Known limits of these numbers, stated in the reports themselves: the driver and the server share
one 8-CPU machine and the driver is a single-threaded Node process, so latency is an upper bound;
the SSE half answers `401` without a `pg_session`/bearer token, so no stream was measured.
