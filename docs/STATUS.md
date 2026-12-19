# Implementation status

Honest ledger of what exists today versus what the PRD plans. Nothing here is aspirational.

## Milestone 1 — monorepo + frozen contracts ✅

- `pnpm` workspace, `tsconfig.base.json`, project references, CI workflow, `docker-compose.yml` (Postgres 16 + Redis 7, only needed from milestone 7).
- `@proofgate/types`: IR, findings, decisions, verification, events, config, scan contracts plus zod twins.
- Guard test: `AdvisoryResultSchema` **rejects** `suppress`, `cvssOverride` and `gateAction` — the AI cannot veto a finding.
- Additive change since freeze: `ScanResult.decisionSummary` (optional) and `DecisionSummary`.

## Milestone 2 — offline analysis engine ✅

| Piece | File | State |
| --- | --- | --- |
| Zero-config program, POSIX paths, partial AST recovery | `src/adapters/ts-program.ts` | working |
| Import map (ESM, `import x = require`, CommonJS `require`) | `src/indexers/import-map.ts` | working |
| Function registry (incl. anonymous handlers and callbacks) | `src/indexers/function-registry.ts` | working |
| Express 2-pass router mounting + middleware `orderIdx` | `src/indexers/express-recognizer.ts` | working |
| Next.js App Router, `pages/api`, `"use server"` actions | `src/indexers/nextjs-recognizer.ts` | working |
| Call graph + iterative Tarjan SCC | `src/indexers/call-graph.ts` | working |
| Basic-block CFG with early-return auth/containment edge flags | `src/analysis/cfg-builder.ts` | working |
| Field-sensitive taint state, worklist fixpoint (K = 10, widening) | `src/analysis/function-analyzer.ts` | working |
| Bottom-up summaries over SCCs | `src/analysis/summary-engine.ts` | working |
| Sink + sanitizer catalogues | `src/analysis/sinks.ts`, `sanitizers.ts` | working |
| Deterministic CVSS 3.1 | `src/analysis/cvss.ts` | working |
| Canonical AST hashing | `src/memory/ast-normalizer.ts` | working |
| Bounded diff context planner (bidirectional BFS) | `src/analysis/context-planner.ts` | working |

### Known limitations (deliberate, documented in code)

- `switch` clauses are treated as parallel branches (no fall-through modelling).
- Callbacks are analysed one level deep (cap of 3) with all parameters tainted.
- Taint through unresolved external functions is propagated as pass-through.
- `noLib` is enabled: ProofGate resolves symbols, it does not type-check application code.

## Milestone 3 — ten rules, reporters, AST cache, decision memory ✅

### Rules (all ten, `src/analysis/rules/*`)

| Rule | CWE | Detects |
| --- | --- | --- |
| `sqli` | CWE-89 | request data concatenated into a SQL query |
| `nosqli` | CWE-943 | request data reaching a Mongo filter (whole-container → BLOCK, scalar → review) |
| `auth` | CWE-306 | non-public route with no auth guard in front of it |
| `cmd-exec` | CWE-78 | request data reaching `exec`/`execSync` |
| `ssrf` | CWE-918 | request data used as the URL of an outgoing request |
| `path-traversal` | CWE-22 | request data reaching a filesystem path |
| `redirect` | CWE-601 | request data used as a redirect target |
| `idor` | CWE-639 | record fetched by a request id with no ownership scope (always `needs_human_review`) |
| `secrets` | CWE-798 | hardcoded credentials (Shannon entropy + known key shapes, value redacted) |
| `config` | CWE-16 / 942 / 295 / 614 / 250 / 1188 | permissive CORS, disabled TLS verification, insecure cookies, root/unpinned Dockerfile |

- Early-return validation guards (`if (!isAllowedUrl(url)) return 400;`) mark the guarded
  argument sanitised in the CFG, so allow-list patterns do not produce findings.
- Secret values never appear in findings, SARIF or Markdown — only a redacted prefix + length.

### Reporters

- `src/reporters/sarif.ts` — SARIF 2.1.0 (rules, levels mapped from the gate action, physical
  locations, `partialFingerprints` = finding id + AST hash, `suppressions` for decision-suppressed
  findings). Deterministic: no timestamps.
- `src/reporters/markdown.ts` — idempotent PR comment starting with `<!-- proofgate:pr-comment -->`,
  summary table, per-finding attack path / evidence / remediation, suppressed + scanner-warning
  sections. Byte-identical for an unchanged scan.

### AST cache (`src/cache/ast-cache.ts`)

- Content-addressed **function summaries**, one key per file covering the transitive closure of
  imports *and* resolved call edges, the analyser version and the config fingerprint. A cached
  summary is only reused when everything it can depend on is byte-identical.
- Written atomically (`write .tmp` → `rename`); a corrupt/unreadable file is discarded and rebuilt;
  entries are shape-validated on load, and only keys touched in the current run are persisted.
- Enabled only when `cacheDir` is given **or** `<root>/.proofgate` already exists — a scan never
  creates files in a repository that has not opted in. `cacheDir: null` disables it.
- Measured on the 14-file Express fixture (8 interleaved runs, alternating order, medians):
  summary phase **23 ms → 2 ms**, whole scan **86 ms → 69 ms**. Indexing (~60 ms) is *not* cached,
  and route taint runs re-run every time, so the ceiling on this fixture is roughly 20 %.
  Findings are byte-identical with and without the cache (asserted in tests).
- Re-run the measurement with `node scripts/bench-cache.cjs`.

### Decision memory (`src/memory/decision-store.ts`)

- `.proofgate/decisions.json` (zod-validated, atomic writes, never throws).
- Matching is by `(ruleCwe, filePath, symbolName, astHash)` — structure, not line numbers, so
  reformatting keeps a suppression alive.
- Same location + different `astHash` ⇒ the decision flips to `suspended_drift` (persisted) and the
  finding resurfaces with the reason in its evidence.
- Expired, revoked and "fixed" decisions all resurface their finding. Suppressed findings stay in
  the report as `PASS` with `decisionId` for audit.
- A corrupt or schema-invalid file means "no decisions + a warning": a broken decision can never
  hide a vulnerability.

### Resilience suite (`packages/core/test/resilience`, 38 tests, `pnpm test:resilience`)

Broken syntax (partial AST recovery), non-JS files, empty/missing roots, mutual and self recursion,
missing/broken/restrictive tsconfig, non-git and broken-git directories, six corrupt-cache shapes,
tampered cache entries, stale `.tmp` files, five corrupt-decision shapes, and pathological input
(>500 KB files, 250-deep nesting, 800 functions, a 20 000-element literal).

Two real defects were found by this suite and fixed:

1. `ts.readConfigFile` can *throw* (TypeScript "Debug Failure") on a malformed `tsconfig.json`;
   `createProgramContext` now guards every compiler call, so a broken config can never take a scan down.
2. Partial-AST warnings existed on the `FileIR` but were dropped from `ScanResult.warnings`;
   they are now surfaced per analysed file.

### Measured on the fixtures (current code)

- Express fixture: 14 files, 27 functions, 17 routes → **21 findings (13 BLOCK / 8 WARN)**,
  none on the deliberately safe variants; full scan 260 ms cold in a fresh process.
- Next.js fixture: 5 files, 3 routes → 4 findings; guarded and parameterised routes produce none.
  113 ms full scan.

### Known gaps in milestone 3

- `ScanOptions.budgetMs` is accepted but **not implemented** (nothing in the pipeline consults it).
- The cache stores summaries only; indexing and route taint runs are repeated every scan.
- `sarif-importer.ts` (merging `npm audit` / Semgrep SARIF) from the PRD is not built.
- Decision drift is persisted automatically during a scan, which can dirty a working tree.

## Milestone 4 — CLI + pre-commit hook ✅

`packages/cli` (`proofgate`), built on `commander`, no network access except the
optional `--from <url>` decision import.

| Command | Behaviour |
| --- | --- |
| `proofgate init [--force]` | writes `.proofgate/config.json`, an empty decision store and `.gitignore` entries; prints the detected framework/database stack (deterministic profile — the PRD's AI profiler arrives with the provider in milestone 5) |
| `proofgate scan [--staged\|--full\|--range --base --head]` | runs the gate. Flags: `--rules`, `--max-files`, `--max-depth`, `--no-cache`, `--no-decisions`, `--json`, `--sarif <file>`, `--pr-comment`, `--pr-comment-file <file>`, `--verbose`, `--quiet`, `--fail-on block\|warn\|never` |
| `proofgate decide <finding-id>` | records `suppress` / `false_positive` / `accepted_risk` / `fixed` with a mandatory `--rationale` and optional `--expires 2026-12-31 \| "in 90d" \| never` |
| `proofgate decisions [--revoke <id>] [--json]` | lists or revokes decisions |
| `proofgate hook install\|uninstall\|status` | writes `.git/hooks/pre-commit`; an existing foreign hook is backed up and chained, and restored on uninstall |
| `proofgate pull-decisions --from <file\|url>` | merges decisions (offline/portable path; hosted sync ships with the server in milestone 7) |
| `proofgate ui [--port]` | starts the local console |

Exit codes: `0` pass, `1` gate blocked, `2` usage/runtime error. The pre-commit
hook runs `proofgate scan --staged --quiet`, so a BLOCK fails the commit while
WARN lets it through with the reason printed.

24 CLI tests cover every command, exit-code contract, decision round-trip
(record → suppressed → revoked → resurfaced), hook chaining, and the failure
paths (missing rationale, unknown finding id, invalid expiry, unparsable
decision source, unbindable port).

**Not included:** `proofgate fix` — it needs the exploit-verified patch loop and
ships with milestone 5 rather than as a stub that pretends to patch.

## Interactive console (pulled forward from milestone 8) ✅

`packages/console` — a dependency-free local web UI over the **real** engine.

- Node HTTP server bound to `127.0.0.1`; the UI only renders, the engine computes.
- Views: gate verdict + counters (incl. summary-cache hits/misses and decision counters),
  filterable finding list (severity / gate action / rule / text), finding detail (CWE, CVSS vector,
  status, AST hash, decision id), **interactive attack path**
  (route → source → call chain → sink, click a step for its details), evidence, remediation,
  and the context budget (which files were analysed and why).
- `POST /api/scan` runs `analyze()`; `POST /api/report` re-runs the scan and returns SARIF 2.1.0 or
  the idempotent PR-comment Markdown (the UI offers "Download SARIF" and "Copy PR comment").
- 13 server tests (health, meta, static, traversal rejection, scan, rule filter, SARIF, Markdown,
  bad input, method rejection).

```bash
pnpm build
node packages/console/dist/bin.js 4173      # http://127.0.0.1:4173
```

Known limits: scanning is synchronous (a slow repository blocks the request), and the
console has no authentication — it must stay on localhost. The Next.js + React Flow
dashboard from the PRD remains milestone 8.

## Test totals

| Suite | Command | Tests |
| --- | --- | --- |
| core | `pnpm --filter @proofgate/core run test` | 111 |
| core resilience | `pnpm test:resilience` | 38 |
| types | `pnpm --filter @proofgate/types run test` | 12 |
| console | `pnpm --filter @proofgate/console run test` | 13 |
| cli | `pnpm --filter proofgate run test` | 24 |

## Not built yet

| Milestone | Content |
| --- | --- |
| 5 | Sandbox verifier (`FAIL -> PATCH -> PASS`), advisory AI providers, `proofgate fix` |
| 6 | LSP + VS Code extension |
| 7 | Fastify server, Postgres, Redis/BullMQ, GitHub PR bot |
| 8 | Next.js dashboard |
| 9 | Docker sandbox + deployment |
| 10 | Benchmarks at scale, k6 |
