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

## Milestone 4 — CLI + pre-commit hook (plus `fix` from milestone 5) ✅

`packages/cli` (`proofgate`), built on `commander`, no network access except the
optional `--from <url>` decision import.

| Command | Behaviour |
| --- | --- |
| `proofgate init [--force]` | writes `.proofgate/config.json`, an empty decision store and `.gitignore` entries; prints the detected framework/database stack (deterministic profile — the PRD's AI profiler arrives with the provider in milestone 5) |
| `proofgate scan [--staged\|--full\|--range --base --head]` | runs the gate. Flags: `--rules`, `--max-files`, `--max-depth`, `--no-cache`, `--no-decisions`, `--json`, `--sarif <file>`, `--pr-comment`, `--pr-comment-file <file>`, `--verbose`, `--quiet`, `--fail-on block\|warn\|never` |
| `proofgate decide <finding-id>` | records `suppress` / `false_positive` / `accepted_risk` / `fixed` with a mandatory `--rationale` and optional `--expires 2026-12-31 \| "in 90d" \| never` |
| `proofgate decisions [--revoke <id>] [--json]` | lists or revokes decisions |
| `proofgate hook install\|uninstall\|status` | writes `.git/hooks/pre-commit`; an existing foreign hook is backed up and chained, and restored on uninstall |
| `proofgate fix <finding-id>` | runs the exploit-verified `FAIL -> PATCH -> PASS` loop and writes the accepted patch (milestone 5, below) |
| `proofgate pull-decisions --from <file\|url>` | merges decisions (offline/portable path; hosted sync ships with the server in milestone 7) |
| `proofgate ui [--port]` | starts the local console |

Exit codes: `0` pass, `1` gate blocked, `2` usage/runtime error. The pre-commit
hook runs `proofgate scan --staged --quiet`, so a BLOCK fails the commit while
WARN lets it through with the reason printed.

24 CLI tests cover every command, exit-code contract, decision round-trip
(record → suppressed → revoked → resurfaced), hook chaining, and the failure
paths (missing rationale, unknown finding id, invalid expiry, unparsable
decision source, unbindable port); 8 more cover `fix` (see milestone 5).

## Milestone 5 — sandbox verification + bounded advisory AI ✅

`packages/verifier`. Nothing here is simulated: the loop runs real code in a real
worktree and only reports what it observed.

| Piece | File | State |
| --- | --- | --- |
| Environment allow-list, hard timeout, process-tree kill | `src/sandbox/env-sanitizer.ts` | working |
| Ephemeral git-worktree sandbox, staged-diff apply, `node_modules` link, orphan reaper | `src/sandbox/worktree-sandbox.ts` | working |
| Providers: `disabled` (default), `ollama`, `gemini`; 8 s timeout; strict zod validation | `src/ai/llm-provider.ts` | working |
| Veto-proof advisory triage | `src/ai/advisory-triage.ts` | working |
| Bounded AST slice + diff normalisation + synthesis | `src/synth/patch-synthesizer.ts` | working |
| `FAIL -> PATCH -> PASS` loop with 2 retries | `src/verify-loop.ts` | working |

### What the loop actually proves

1. **Prepare** — a detached git worktree at `HEAD`, optionally with the staged
   diff applied; `node_modules` is linked (Windows junction) so the sandbox
   starts in well under a second. Orphaned worktrees older than 10 minutes are reaped.
2. **Baseline rescan** — the finding must be reported by the engine on the
   pristine sandbox tree, otherwise `FAILED_TO_REPRODUCE` (no provider call is made).
3. **Exploit before** — the generated exploit test is written to
   `.proofgate/verify/exploit.test.js` and must **fail**. A test that passes on the
   vulnerable code proves nothing and yields `FAILED_TO_REPRODUCE`.
4. **Patch → typecheck → rescan → exploit after → repository tests** — every step
   must be clean, and the rescan must show the finding gone *and* no new findings.
5. **Retries** — on failure the stderr is fed back to the provider, 2 extra attempts.
6. **Honest labels** — when the environment blocks a step (no database,
   missing dependency, compiler unavailable) the result is
   `TYPE_AND_RESCAN_VERIFIED`, never `VERIFIED`. `SKIPPED` means nothing could be
   attempted (no sandbox, no provider); `ERROR` means the infrastructure failed.

Statuses: `VERIFIED`, `TYPE_AND_RESCAN_VERIFIED`, `REJECTED`, `FAILED_TO_REPRODUCE`,
`SKIPPED`, `ERROR`. Every result carries the step log (`step`, `ok`, output, duration).

### The AI layer cannot move the gate

- `AdvisoryResult` has only `explanation`, `escalateToHuman`, `confidenceNote`; the
  zod schema is `.strict()` and `assertNoVetoFields` additionally rejects
  `suppress`, `suppressed`, `cvssOverride`, `gateAction`, `severity`, `status`,
  `decision`, `ignore` **by name**.
- A provider that returns a veto field, throws, or times out degrades to the
  deterministic fallback advisory (which escalates to a human) and the attempt is
  flagged — `triageFinding` never throws and never blocks the pipeline.
- The default provider is `disabled`: no network call, no model, and `fix` honestly
  reports `SKIPPED` rather than pretending to patch.

### `proofgate fix <finding-id>`

```
--provider disabled|ollama|gemini   (default: $PROOFGATE_LLM, else disabled)
--model <name> --apply --out <file> --staged --retries <n> --timeout <ms>
--no-link-node-modules --keep-sandbox --explain --json
```

- Writes the accepted patch (and the exploit test) to `.proofgate/verify/` and adds
  that directory to `.gitignore`; the working tree is untouched unless `--apply`
  is passed, and only an accepted patch is ever applied.
- Exit codes: `0` accepted patch, `1` rejected / not reproduced, `2` skipped, error
  or usage problem.
- `--explain` prints the bounded advisory; it cannot change the gate decision.

### Two real defects found by the milestone-5 tests (both fixed)

1. `git worktree remove` / `fs.rmSync` followed the Windows `node_modules` junction
   and deleted the **host's** dependencies. The link is now unlinked first
   (`unlinkLinks`) and a test asserts the host copy survives destruction.
2. `normalizeDiff` trimmed trailing whitespace, which destroys the single-space
   context line of an empty line and made `git apply` report `corrupt patch`.
   Whitespace is no longer trimmed (regression test in `patch-synthesizer.test.ts`).

### Measured

- Full `VERIFIED` run on the express fixture (prepare + baseline rescan + exploit
  before + patch + rescan + exploit after + tests): ≈1.3–2.0 s in the test suite;
  a deliberately ineffective patch is rejected after the full retry budget in ≈1.2 s.

### Known gaps in milestone 5

- **No network isolation.** The worktree sandbox is not a container: exploit tests
  can reach services on localhost and the internet. The Docker sandbox
  (`--network=none`, `--pids-limit=64`, warm dependency cache) is milestone 9.
- **The `node_modules` link is not read-only.** It avoids reinstalling, but a
  process inside the sandbox can write through it into the host's `node_modules`.
- The environment allow-list deviates from the PRD on Windows (`SystemRoot`,
  `PATHEXT`, `TEMP`, `TMP`, `COMSPEC`, `WINDIR` are added) because `node.exe` will
  not launch without them. None of them carry credentials.
- Verification requires a git work tree; a non-git export falls back to `SKIPPED`.
- `ScanOptions.budgetMs` is still accepted but unimplemented.
- No template-based patch synthesis: without a configured provider there is no
  patch, by design.


## Milestone 6 — language server + VS Code extension ✅

`packages/lsp` (`@proofgate/lsp`, milestone 6) and `packages/vscode-ext` (`proofgate-vscode`).

### Language server (`packages/lsp`)

- Real `vscode-languageserver` over stdio (`src/bin.ts`); every testable piece lives in its own
  module (`debounce`, `single-flight`, `diagnostics`, `analysis-service`, `patch`, `bridge`,
  `gate-status`, `protocol`) and `src/server.ts` only wires the connection.
- **Triggers:** analysis runs on `didSave` only, behind a 300 ms debounce (configurable through
  `initializationOptions` / `didChangeConfiguration`). The server declares
  `TextDocumentSyncKind.None` and registers no change handler; the integration test asserts that
  `didOpen` and a stray `didChange` publish nothing — a scan never runs on a keystroke.
- **Single-flight:** a newer save cancels the in-flight scan; a superseded run throws
  `SupersededError` from its progress callback and never publishes diagnostics.
- **Diagnostics:** gate action → severity (`BLOCK` → Error, `WARN` → Warning, `PASS` → Information,
  so decision-suppressed findings still show), rule id + CWE in the message, evidence attached as
  `relatedInformation`, code = finding id so CodeActions can map back.
- **Requests/notifications:** `proofgate/gateStatus`, `proofgate/latestFindings`,
  `proofgate/scanWorkspace`, `proofgate/verifyFix`, `proofgate/verificationProgress`.
- **CodeAction "Propose & Verify Fix":** drives `@proofgate/verifier` and returns a `WorkspaceEdit`
  **only** when the status is `VERIFIED` / `TYPE_AND_RESCAN_VERIFIED` *and* the patch applies to the
  current buffer (strict context match cross-checked against a line-based application). Otherwise it
  returns no edit and an honest message; with the default `DisabledProvider` it reports `SKIPPED`.
- **Read-only by construction:** a diagnostic scan passes `cacheDir: null` and reads decision memory
  from a temporary copy of `.proofgate/decisions.json`; a test asserts the repository file is
  byte-identical afterwards and that no cache file appears.

### Extension (`packages/vscode-ext`)

- Contributes commands (`Scan Workspace`, `Propose & Verify Fix`, `Show Attack Path`,
  `Restart Server`), settings (`debounceMs`, `provider`, `enabledRules`) and the
  `proofgate.attackPath` tree view; spawns the language server over stdio with a crash watchdog
  (bounded restarts with backoff, surfaced in the status bar).
- Status bar renders `ProofGate: BLOCK (2)` / `WARN` / `PASS` / `starting…` / `crashed (n/m)`.
- The wire shapes are mirrored in `src/protocol.ts` (the client talks JSON-RPC, so it depends on
  neither `@proofgate/lsp` nor `@proofgate/types`).

### Measured

- In-process integration test (real message connection, 3-file vulnerable fixture, Windows):
  `didSave` → `publishDiagnostics` **533 / 630 / 756 / 921 ms** across runs including the 300 ms
  debounce; explicit `proofgate/scanWorkspace` → publish **56–93 ms**.
- 50 LSP tests + 27 extension tests, all green; both packages typecheck (sources and tests).

### Known gaps in milestone 6

- **No real editor was driven.** `extension.ts` and `attack-path-view.ts` are type-checked only
  (`vscode-languageclient` cannot load outside an editor host). The status-bar text, watchdog
  budget, server-path resolution and attack-path tree model are unit-tested; the full server round
  trip (initialize → didOpen → didSave → diagnostics → codeAction → gateStatus/latestFindings/
  verifyFix + progress notifications) is exercised over a real connection.
- The verified-fix path is tested with an injected mock provider and a real worktree sandbox; no
  real model was called.
- `analyze()` has no read-only decision mode, so drift/expiry flips are applied for the scan but not
  persisted back to the repository — the temp copy keeps the file untouched.
- Core only applies `maxFiles`/`maxDepth` in `staged`/`range` mode, so the context cap has no effect
  on a save-triggered full scan.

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
| verifier | `pnpm --filter @proofgate/verifier run test` | 59 |
| lsp | `pnpm --filter @proofgate/lsp run test` | 50 |
| vscode-ext | `pnpm --filter proofgate-vscode run test` | 27 |
| console | `pnpm --filter @proofgate/console run test` | 13 |
| cli | `pnpm --filter proofgate run test` | 32 |

## Not built yet

| Milestone | Content |
| --- | --- |
| 7 | Fastify server, Postgres, Redis/BullMQ, GitHub PR bot |
| 8 | Next.js dashboard |
| 9 | Docker sandbox + deployment |
| 10 | Benchmarks at scale, k6 |
