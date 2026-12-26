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
- Look: a dark shell after an enterprise security console — a navy sidebar with grouped views, a top
  bar with the page name and the repository breadcrumb, a header card with the gate verdict and the
  counters, a tab row with the active view in blue, and dark panels. Red, orange and green stay
  highlights only (gate verdict, severity and gate badges, attack-path sink/source/guard nodes,
  remediation, warnings, error status); blue is the action colour — `Scan`, `Clone & scan`, the
  active tab and the active sidebar entry are the blue ones.
- **Brand mark:** the sidebar logo and the top-bar mark are the supplied ProofGate shield
  (`public/proofgate-mark.png`, 541×647, transparent — the same artwork the dashboard's loading
  screen assembles) and the page's favicon is `public/icon.png` (512×512). Because the navy half is
  almost the sidebar colour, both get a light rim; the artwork itself is untouched.
- Layout: the sidebar (Analysis: Findings with the finding count, Attack graph, Files, Plain
  language, CI snippet; Repository: Scan history), the top bar with `Change repository` — the
  repository field, the scan options and the clone link fold away once a scan is on screen — then the
  status line, the header card, and the tab row with the export buttons at its right end. One view is
  on screen at a time; every view has a `Back to findings` button and Escape does the same. On a
  narrow window the sidebar becomes a row of view chips above the page.
- **Reading a scan:** the header card leads with the gate word and a plain sentence ("Do not ship this
  yet"), then four counters (findings, blocking, warnings, duration); the rest — gate reason, files
  read, routes, context cap, summary cache, decisions — sits behind `More about this scan`. The
  findings list is filtered with counted chips (severity and gate, pressed when they are the filter),
  a search box and ten rule switches behind `Rules (10)`; a `Clear filters` link appears as soon as
  something is filtered and the header says "4 of 21 findings". Rows are a listbox: Enter or Space
  selects, the arrow keys move, and the selected row is focused. The detail panel opens with what the
  finding is, why it matters and how to fix it (fixed wording, the same text the plain-language view
  uses), then the attack path, the evidence and the technical fields, with the context budget behind
  a disclosure. Before the first scan a three-step hint says what to do; after it, the summary card
  and the export buttons fold away in every view except Findings, so each view starts right under the
  tab row.
- **Plain-language summary:** `Plain language` (a tab and a sidebar entry, out of reach until a
  scan has finished) opens a view that restates the same findings in everyday words: a verdict
  headline ("Do not ship this yet" / "Safe to ship, but it needs attention" / "No blocking problems
  found"), a counted intro, then every finding grouped by severity with *What we found*, *Where*
  (`file, line`), *Why it matters* and *What to do*, a one-line "For the developer" with the original
  title, CWE, CVSS score and gate action, and a list of files with problem counts. The wording is
  fixed text per rule and per CWE — no model is involved — so the panel cannot add, drop or
  re-grade a finding; findings that need human review say so, findings a decision already accepted
  are labelled, and at most 200 items are shown (the rest are in the findings list).
- **Repository file viewer:** `Files` (a tab and a sidebar entry, out of reach until a scan has
  finished) shows a two-pane view: the repository's files as a tree with a problem count on every file that has
  one, and the selected file's code with line numbers, the problem lines marked in red, orange or grey
  by severity, and a row of chips that jump to them. Clicking a marked line selects that finding, and
  `Open this finding` closes the panel on it; the detail panel's `Show in file` button does the reverse.
  The server lists files with `GET /api/tree?root=` (dependency, VCS and build folders skipped, 12
  levels deep, 5 000 files at most with `truncated`) and reads one with `GET /api/file?root=&path=` — a path that leaves
  the root is refused, a binary file is reported as `binary` with no content, and a file over 512 KB is
  cut to `truncated`. Both refuse a foreign `Origin`. The view shows the file as it is on disk now, so
  after an edit the marked lines can differ from the scan's.
- **Scan history and diff:** every scan is saved (`~/.proofgate/console-scans`, or the directory in
  `PROOFGATE_CONSOLE_SCANS_DIR`; one JSON file each, the
  50 most recent kept, outside the repository being scanned) and `Scan history` in the sidebar lists
  the saved scans for the repository on screen — date, verdict, problem count, files, duration, mode.
  A row can be opened onto the main view, compared with the scan on screen, or deleted
  (`GET|DELETE /api/history`, `GET|DELETE /api/history/<id>`, `GET /api/diff?from=&to=`, all
  origin-checked, ids that are not plain file names refused). The diff compares finding ids (rule +
  location + AST hash) and says how many are new, fixed, changed and unchanged, listing the first three
  groups; code that moved shows as one fixed plus one new finding, because the id includes the line and
  the AST hash. A saved scan that is opened is exported as it was saved — `POST /api/report` with a
  `historyId` renders that stored result instead of re-scanning — so a SARIF or PR comment opened from
  history never describes newer code than the scan on screen.
- **Scan options:** `Scan options` sits beside `Mode` and `Scan` and opens a panel under the scan bar.
  Rules to run: one chip per rule, all on by default — a switched-off rule is not run, so it reports
  nothing, and the button says how many are off. Context window (`maxFiles`, `maxDepth`) appears only
  for `staged` and `range` scans, because a full scan reads every file and the engine ignores the caps
  there; the note says so instead of hiding the reason. `range diff (base…head)` is a third mode and
  shows the base and head refs. The server checks all of it: an empty, non-array or unknown rule list
  is `400`, a cap that is not a whole number in range (1–5 000 files, 1–64 hops) or an explicit `null`
  is `400`, and a ref that git could read as an option (`--upload-pack=…`, leading `-`, `..`, spaces,
  over 200 characters) is `400` — refs reach git as one argv element and never through a shell, but a
  leading `-` would still be read as an option. When git cannot give the diff the engine falls back to
  a full scan and the status line says so.
- **CI snippet:** `CI snippet` (a tab and a sidebar entry) writes a
  `proofgate scan` command and a GitHub Actions job for the options on screen — mode, rules, context
  caps and refs, plus `--fail-on block --sarif proofgate.sarif --pr-comment-file
  proofgate-comment.md`. `proofgate scan` takes no path: it analyses the directory it runs in, so the
  panel says to run it from the repository root, and the note states that it exits 1 when the gate
  blocks. The panel also says that ProofGate is not published to a registry and that the console has
  not run the workflow. A ref that is not a plain git ref is refused before anything is written, so
  no typed text can reach the command or the YAML; a snippet that was not written is cleared.
- **Shareable report:** `Download HTML report` writes one self-contained file
  (`proofgate-report.html`): the plain-language panel of the scan on screen with the console's own
  stylesheet inlined, the header with the scanned counts and the verdict, and no script, no `src`, no
  network reference and no absolute path. It is the same markup the panel shows — the wording is
  generated, not copied to a second place — so it cannot add, drop or re-grade a finding.
- **Accept with reason:** `Accept with reason…` in the detail panel opens a form — decision type
  (accepted risk, false positive, suppress, fixed), a required reason, an optional expiry
  (`never`, `in 90d`, `2026-12-31`) and who decided — and names the file it will write,
  `<repository>/.proofgate/decisions.json`. The button stays disabled until a box confirms that the
  repository will be written to. `POST /api/decide` (origin-checked) re-scans the repository in full
  mode and refuses when the finding is no longer there, so a decision never describes code that has
  changed or a saved scan; it writes through the same `DecisionStore` as `proofgate decide`, and the
  expiry and finding lookup are the same two functions the CLI uses (they now live in
  `@proofgate/core`, and the CLI re-exports them). A missing reason, an unknown type, an unparseable
  expiry, an over-long reason or name, a finding that is gone, a bad root and a foreign origin are all
  refused and nothing is written. After a decision the console scans again, so the finding on screen
  shows its new gate action.
- **What the engine writes into a scanned repository:** `.proofgate/decisions.json` is the only file a
  decision touches, but it is not the only thing a scan writes there. `applyDecisions` persists status
  flips (drift, expiry) on every scan that has decisions, and the summary cache switches on as soon as
  `<repository>/.proofgate` exists — so a repository with decisions, or a repository whose folder was
  created by accepting a finding, gets `.proofgate/cache` written by the next scan. A repository with
  no `.proofgate` folder is never written to.
- **Attack graph:** `Attack graph` draws the selected finding's attack path as an SVG node graph —
  the finding in blue, its steps in a column coloured by kind (route blue, source orange, sink red,
  guard green) and the files those steps touch, a file that holds other findings outlined in orange —
  beside a panel that names the finding, its remediation, its evidence, the node that was clicked and
  a code box with the finding id, location, rule and severity. A picker above the graph switches the
  finding. The graph is drawn from the scan result alone, so it shows nothing the scan did not report.
- Views: gate verdict + counters (incl. summary-cache hits/misses and decision counters),
  filterable finding list (severity / gate action / rule / text), finding detail (CWE, CVSS vector,
  status, AST hash, decision id), **interactive attack path**
  (route → source → call chain → sink, click a step for its details), evidence, remediation,
  and the context budget (which files were analysed and why).
- `POST /api/scan` runs `analyze()`; `POST /api/report` re-runs the scan and returns SARIF 2.1.0 or
  the idempotent PR-comment Markdown (the UI offers "Download SARIF" and "Copy PR comment").
- **Local path:** the Repository field takes a path, and there are four ways to fill it without
  pasting one. `Choose folder…` and `Choose file…` open the **browser's** own picker; `Upload repo…`
  copies a folder into a temporary workspace (below); and `List…` browses folders inside the page
  (`GET /api/browse?path=`, sub-directories only, parent path, 500-entry cap with `truncated`;
  `400` file, `404` missing, `403` unreadable).
  A browser never tells a page where a picked file lives, so the selection is sent to
  `POST /api/locate` as a fingerprint — the folder name, up to 20 files with their sizes and the hex
  of their first 1024 bytes, plus up to 500 further files with their sizes — and the server searches
  for a directory that satisfies **all** of it (cwd, the home directory and its usual sub-folders,
  then every drive root; depth 6, 300 000 entries, 8 s budget; dependency, cache and system folders
  skipped). A match is proven by content and never guessed: a search that finishes with no match is
  `404 not-found`, one that ran out of budget is `503 gave-up`, two matches are `409 ambiguous` with
  the candidates, and a foreign
  `Origin` is refused (`403`). Once one match is proven the search keeps going for 1.2 s to look for
  a second copy and then stops, so a successful answer carries `complete: false` — uniqueness is not
  established. Choosing a file fills the field with the folder that contains it, because the engine
  scans directories.
- **Clone from a link:** a bar under the scan controls takes a public repository link, and
  `Clone & scan` (`POST /api/clone`) clones it into a temporary directory, fills the Repository field
  with that directory and starts the scan. Only http(s) links to github.com, gitlab.com, bitbucket.org,
  codeberg.org, gitee.com and git.sr.ht are accepted — no credentials, no port, no query or fragment,
  no other git transport — and the clone is one branch, one commit deep, without tags, with prompts
  disabled, a 120 s timeout and a 400 MB cap that deletes an oversized clone. A failed, timed-out or
  oversized clone leaves nothing behind, and clones older than 6 hours are removed at start-up.
- **Upload a repo:** `Upload repo…` opens the browser's folder picker and uploads the whole folder
  into a temporary workspace (`POST /api/upload` opens a session, `PUT /api/upload/<id>?path=<relative>`
  stores one file, `POST /api/upload/<id>/commit` closes it and returns the directory to scan,
  `DELETE /api/upload/<id>` discards it). The client skips `.git`, `node_modules`, build output and
  other dependency folders and files over 10 MB, and reports how many it skipped; the server refuses
  any path that would leave the session directory (absolute, drive letter, `..`, NUL, too deep) and
  caps a session at 10 MB per file, 300 MB and 20 000 files. Uploads live under the OS temp
  directory, never inside a user repository, and directories older than 6 hours are removed at
  start-up (in hosted mode the reaper also removes them while the server runs).
- **168 tests:** 11 hosted-mode tests (the token, the disabled routes, the session-owned roots, the
  per-session history, the scan budget, sign-out deleting what the session brought, the retention
  reaper) and 53 server tests (health, meta, static, traversal rejection, scan, rule filter, SARIF,
  Markdown, bad input, method rejection, the browse endpoint, `POST /api/locate` — found, ambiguous,
  not-found, wrong size, listed files as evidence, file, malformed and non-JSON body, foreign origin,
  wrong method — `POST /api/clone` — success, refusals before git runs, foreign origin, wrong method —
  and the upload session:
  paths, escapes, sizes, commit, delete, methods — the file viewer routes: tree, text file, truncated,
  binary, outside the root, foreign origin — and scan history: saving unless refused, listing, reading
  back, diff, delete, a report rendered from a saved scan without scanning or saving again, and every
  refusal — and scan options: running only the given rules, every refused rule list, accepted and
  refused context caps, refused refs, a range scan falling back to a full scan), 10 unit tests for the
  lookup itself (all samples
  must match, listed files rule out a twin, missing/wrong-size/escaping listing, ambiguity, wrong
  content, depth limit, file match, request validation, search roots), 12 for the clone module (link
  parsing, every refusal rule, the git failure reason, the clone arguments, success, cleanup after a
  failure, the size cap, the stale sweep), 9 for the file listing and reader (skip lists, the file
  cap, binary detection, the size cap, path escapes), 9 for the history store and the diff (save, list,
  read back, filter by repository, remove and clear, refused ids, unreadable files, the 50-scan cap;
  new, fixed, changed and unchanged findings), plus 64 client tests that run
  the real `public/app.js` in a `vm` with a minimal DOM stub against a real server (list
  open/navigate/up/typed path/bad path/select/Esc, choose folder/file: picker opens, real path lands in
  the field, two copies refused, nothing found, folder of a picked file, dismissed picker; upload:
  picker, relative paths, skips, empty choice; a real scan of `benchmarks/fixtures/express-vuln` that
  checks the finding fields render as `dt`/`dd` rows and that the export buttons appear; and the
  plain-language panel: disabled before a scan, verdict headline, the same number of items and the
  same severities as the badge list, a file and line on every item, the close button, and the wording
  for a scan that found nothing; and the clone bar: no link, a refused link, and a clone that fills
  the field and starts the scan; the file viewer: files listed and marked, code with problem lines,
  opening the finding from a line, and the jump back from the detail panel; and scan history: two
  scans listed newest first, an unchanged comparison, a comparison after a file with problems is
  removed, opening a saved scan and deleting one; and scan options: the panel and its ten rules, the
  context fields appearing only for staged and range scans, a scan restricted to one rule, the refusal
  with every rule off, the refused caps, and the range refs and fallback message; the CI snippet:
  offered only after a scan, the exact command and workflow for the options on screen, the rules, caps
  and refs carried through, a refused ref and the copy message without a clipboard; and the shareable
  report: one file with no script, no `src`, no absolute path, and one item with a file and line for
  every finding of the scan; and accept with reason: the button held until the write is confirmed, the
  refusal without a reason, the file written with the reason and the author, the rescan that shows the
  finding as PASS, and Escape; and the shell: the five views in the sidebar and in the tab row, out of
  reach until a scan, the finding count in the sidebar, one view at a time with its name in the
  breadcrumb, the attack graph with its nodes, edges and code box, a clicked node reading its step,
  the graph switched to another finding, and going back with the button and with Escape; and reading
  a scan: the three-step hint before and after a scan, the verdict headline with four counters and
  six behind a disclosure, the lead of the detail panel, the counted chips (their counts, pressing
  one, "4 of 21 findings"), clearing the filters, Enter and arrow-key selection with the listbox
  roles and the roving tabindex, the sidebar `aria-current`, and the summary and the export row
  folding away in another view). Downloads are captured by the stub and read back as text. `hidden` and `disabled` from the
  markup, as a browser would.

```bash
pnpm build
node packages/console/dist/bin.js 4173      # http://127.0.0.1:4173
```

Known limits: scanning is synchronous (a slow repository blocks the request), and the
console has no authentication — it must stay on localhost (`/api/locate`, `/api/clone`, `/api/tree`,
`/api/file`, `/api/decide`, the history routes and a report for a saved scan refuse a
foreign `Origin`, but any local page with the right origin can ask for a lookup or a clone). Saved
scans are plain JSON in the user's home directory and are not encrypted; there is no way to keep more
than 50, and the console never writes a scan into the repository being scanned — but a scan does
write inside `<repository>/.proofgate` when that folder already exists (decision status flips, the
summary cache), and accept-with-reason writes a decision there after the confirmation. Auto-fix is
not offered from the console.

**Hosted mode** is the answer to "it has no authentication": `PROOFGATE_CONSOLE_HOSTED=1` plus a
required `PROOFGATE_CONSOLE_TOKEN` (the server refuses to start without it) runs the same UI on a
public server. The token is exchanged for an `HttpOnly` session cookie by `POST /api/session`;
`/api/browse`, `/api/locate` and `/api/decide` answer `404`; `/api/tree`, `/api/file`, `/api/scan`
and `/api/report` only accept a directory this session uploaded or cloned (`403` otherwise); saved
scans are kept per session; `GET /api/roots` lists what the session brought; scans run one at a time
with a per-session hourly budget; an upload or a clone is deleted after the retention window
(6 hours by default, stated by `/api/meta` and shown on the page) and when the session ends. The
pickers upload instead of locating, the repository field cannot be typed into, and `Accept with
reason…` is not rendered. Outside hosted mode none of this exists. See `docs/DEPLOY-CONSOLE.md`.
 The UI was verified through the
endpoints, the vm-based client tests and headless Chrome screenshots at 1440 px and 900 px wide of
the dark shell (start page, a real scan of `benchmarks/fixtures/express-vuln` with 21 findings and
`BLOCK`, the findings view, the list filtered with the CRITICAL chip — "11 of 21 findings" —, the
attack graph with a clicked sink node, the files view with a marked line, the plain-language view,
the history view, the CI snippet view and the narrow layout).
Accept with reason was exercised in headless Chrome on a temporary copy of `express-vuln` twice: the
requests were `scan → decide → scan`, the second scan answered `suppressed: 1`, and the accepted
finding was listed with a `PASS` gate badge while all 21 findings stayed on screen.
The CI snippet (command and workflow for a full scan) and the report were checked in headless Chrome
too: the downloaded `proofgate-report.html` was 46 420 bytes, had no script and no `src`, held 21
items with `src/config.js, line 3` first, and rendered on its own from `file://`.
Scan options was captured the same way (ten rule chips, the context and range fields appearing only
for a range scan, and a scan with nine rules off reporting the 2 `secrets` findings instead of 21).
The file viewer was captured the same way (16 files, 9 with problems, line 8 of `src/routes/admin.js`
marked), and so was scan history: two scans of a copy of `express-vuln` with `src/config.js` removed
between them listed as `2 saved scan(s)`, the comparison read `0 new · 2 fixed · 0 changed · 19
unchanged`, and opening the newer saved scan closed the panel with "opened the scan saved on …".
The plain-language panel was captured the same way (21 findings, `BLOCK`: "Do not ship this yet",
11 critical / 4 high / 6 medium, `src/config.js, line 3` as the first item), and so was the clone bar:
pasting `https://github.com/OWASP/NodeGoat` cloned the repository, filled the field with the clone
directory and scanned it (45/45 files, 3 findings, `BLOCK`). Measured against GitHub from this
machine: OWASP/NodeGoat cloned in 2.0 s (140 files, 3.97 MB, branch `master`, commit `c5cb68a7…`),
sindresorhus/is in 2.4 s (48 files, 2.09 MB), and a link to a repository that does not exist failed
in 1.5 s with git's own `fatal: repository … not found`. Cloning limits: only the default branch at
one commit is fetched (so a `staged` scan of a clone has no base to compare with), submodules and
Git LFS objects are not fetched, private repositories and hosts outside the list are refused, there
is no cancel button and no progress bar while a clone runs, and only GitHub was exercised live — the
other five hosts were never cloned. Those screenshots showed a rendering bug the vm stub could not see — the finding key/value list
printed `[object HTMLElement]` because a nested `[dt, dd]` pair was stringified; `el()` now flattens
one level and a client test covers it (it fails without the fix). Still unverified: nobody clicked
through the page by hand, so hover/focus states, keyboard order and the browser's own folder picker
are unchecked. Measured on this machine
(Windows, `127.0.0.1:26286`), a folder with three fingerprint files and five listed files was found
in 1.2–1.3 s three times out of three (`200 found`, `complete: false`), a picked file was located in
1.3 s, a folder that is missing or contradicts one listed file cost the full 8 s budget and returned
`503 gave-up` (the UI says the search ran out of time), and scanning the located path returned
`200` with `gateStatus: PASS` and 0 findings for `packages/types`. Uniqueness of a located folder is
only checked inside the 1.2 s window, the search reaches depth 6 and skips dependency, cache and
system folders (so a repository deeper than that, or under an excluded folder, is not found), and the
lookup only covers drives that exist and are readable. The uploader was exercised live too: a session,
three `PUT`s, a refused traversal, `commit`, a real scan of the uploaded directory (`BLOCK`, 2
findings) and `DELETE`. Not implemented: uploading a `.zip`, drag-and-drop of a folder, cancelling an
upload in progress, and a progress bar (the status line reports progress instead).

## Milestone 10 — benchmarks at scale, adversarial evaluation, load test ✅

`benchmarks/` (runner, curated ground truth, pinned corpus lock, adversarial evaluation, k6
script) and `scripts/load-webhooks.cjs`.

```bash
pnpm build
node benchmarks/run-benchmarks.cjs        # writes benchmarks/out/report.{json,md}
node benchmarks/adversarial-llm-eval.cjs
node scripts/load-webhooks.cjs --server-bin packages/server/dist/bin.js --concurrency 500 --duration 30
```

### Corpus results (5 reps each, alternating cold/warm process, nearest-rank p95)

| repo | source @ commit | files | routes | findings | gate | median / p95 ms |
| --- | --- | --- | --- | --- | --- | --- |
| express-vuln | fixture | 14 | 17 | 21 (13 BLOCK) | BLOCK | 731 / 1210 |
| next-vuln | fixture | 5 | 3 | 4 (4 BLOCK) | BLOCK | 357 / 548 |
| dvna | appsecco/dvna @ `9ba473add536` | 13 | **0** | 1 | WARN | 1401 / 1846 |
| nodegoat | OWASP/NodeGoat @ `c5cb68a7084e` | 45 | **1** | 3 | BLOCK | 3048 / 4750 |
| goof | snyk/goof @ `add14ba59e98` (substitute) | 11 | 21 | 1 | BLOCK | 1385 / 1524 |

`snipesecurity/nodejs-goof` is gone (404); it is reported as **not run** and `snyk/goof` is run
separately as an explicitly labelled substitute. Finding digests were identical across all 5 reps
for every repository (determinism check).

### Recall against curated ground truth — the honest problem

| repo | provenance | matched / expected (all classes) | matched / expected (classes a rule can emit) |
| --- | --- | --- | --- |
| express-vuln | fixture design | 13 / 13 | 13 / 13 |
| next-vuln | fixture design | 2 / 2 | 2 / 2 |
| dvna | documented | **0 / 12** | 0 / 5 |
| nodegoat | documented | **1 / 12** | 1 / 7 |
| goof | documented | **0 / 9** | 0 / 5 |

Precision (false positives) was **not** measured and must not be inferred. The ground truth is
hand-curated and incomplete, so recall here is a coverage sanity metric.

The dominant cause is route recognition, not the taint engine: dvna yielded **0 routes**, nodegoat
**1**. Investigation of the corpus shows three Express shapes the recognizer does not handle:

1. `var router = require('express').Router()` — a factory reached through a `require(...)` call is
   not classified as an Express router (dvna `routes/*.js`).
2. `app.use('/app', require('./routes/app')())` — a mount whose argument is a **factory call** is
   not resolved to a router, so its prefix and mount guards are lost.
3. `module.exports = (app, db) => { app.get(...) }` — routes registered on a router/app received as
   a **function parameter** are dropped because the receiver resolves to no router instance
   (nodegoat `app/routes/index.js`).

This is a real recall gap in milestones 2–3, discovered by milestone 10 and recorded here rather
than smoothed over. `benchmarks/out/report.md` lists every missed ground-truth entry with the
reason ("no rule emits this CWE" vs "rule exists but did not fire").

**Reproduced in a minimal fixture** (same handler, only the registration shape differs):

| shape | routes recognised | findings |
| --- | --- | --- |
| `var router = express.Router(); router.get(...); app.use('/api', router)` | 1 | `sqli`, `auth` |
| `var router = require('express').Router(); router.get(...)` (dvna) | **0** | none |
| `app.use('/api', function () { return router; }())` (factory mount) | 1, but **without the mount prefix and guards** | `sqli`, `auth` |
| `module.exports = function (app) { app.get(...) }` (nodegoat) | **0** | none |

So two of the three shapes silently drop every route (and therefore every taint-based finding);
the factory mount keeps the route but loses its prefix and its mount guards, which can turn into
false "missing auth" findings. Fixing this is the highest-value follow-up for recall.

### Adversarial evaluation

Comment-injected (6 prompt-injection / fake-`nosec` / `proofgate:ignore` comments across 13 files)
and literal-injected variants produce **byte-identical findings** to the baseline on both fixtures
(express 21/21/21, next 4/4/4; digests `5d03a48b…` / `dea3ae10…`) — the deterministic engine ignores
instructions found in comments. `PROOFGATE_LLM` was unset, so the LLM half of the comparison was
**not** run.

### Load test

k6 is not installed here, so the committed `benchmarks/k6-webhook-load.js` was never executed and
there are **no k6 numbers**. The Node driver spawned a real `packages/server/dist/bin.js`:

| run | requests | rps | p50 / p95 / p99 | statuses | timeouts |
| --- | --- | --- | --- | --- | --- |
| default config, 450 webhook + 50 SSE VUs, 30 s | 13 758 | 453 | 572 / 4486 / 7025 ms | 202: 1 331, 429: 12 427 | 169 (1.21 %) |
| rate limit raised, workers off | 4 154 | 129 | 3239 / 5213 / — ms | 202: 4 154 | 0 |

Both stated thresholds (p95 ≤ 500 ms, errors ≤ 1 %) **failed** on the default configuration. Every
SSE attempt returned `401` (no session token could be minted without OAuth), so the SSE path was
not measured. Driver and server shared one 8-CPU box, so these latencies are upper bounds.

### Known gaps in milestone 10

- Requested `nodejs-goof` corpus repo no longer exists; substitute run separately.
- No k6 execution; no precision/false-positive measurement; no SSE latency measurement.
- Fixture medians here (731 / 357 ms) are slower than the numbers quoted in milestone 3 because
  several agents and containers were running on the same machine; warm medians were 421.5 / 155 ms.

## Milestone 8 — Next.js dashboard ✅

`packages/web` (Next.js 15 App Router, React 19, @xyflow/react). It reads the HTTP contract in
`docs/API.md`; it never touches Postgres.

- **Routes:** `/` (hero, install guide, pre-loaded interactive attack-path explorer, benchmark
  cards), `/login` (GitHub OAuth entry), `/dashboard` (keyset-paginated scan list, React Flow
  attack-path graph, context-budget trace, live SSE verification runner), `/dashboard/memory`
  (decision memory + `suspended_drift` queue, revoke/restore), `/dashboard/trends` (scans per day,
  p50/p95 latency, CWE distribution, verification pass rate, SARIF export), `/loading` (the
  loading screen on its own), plus
  `/api/gate-proxy/[...path]` — a same-origin proxy that forwards the session cookie and streams SSE.
- **Data layer:** `src/lib/api.ts` is a typed client with an injectable `fetch`; pages render
  server-side. With no API listening the UI says so (`API unreachable — the scan list could not be
  loaded`, proxy `502` with the documented error shape) instead of falling back to data.
- **Demo mode** (`PROOFGATE_DEMO=1`): committed fixtures, a visible "Sample data — not your
  repository" banner on every page, and read-only behaviour (mutations return `403`, buttons
  disabled) rather than faked success.
- **Provenance of the numbers:** benchmark cards only show values that exist in this repository
  (three cards say "not measured"); demo scans/findings come from real `@proofgate/core` runs on
  throw-away git copies of `benchmarks/fixtures/*`; demo decisions and the two verification jobs are
  hand-written and labelled as samples in the UI.
- **Loading screen** (`src/app/loading.tsx` + `src/components/LoadingScreen.tsx`): a full-screen
  splash that assembles the supplied shield artwork, fades away, and starts again if the page is
  still loading. `public/proofgate-mark.png` (541×647, the paper background cut out of the supplied
  artwork) is the source; `public/proofgate-band.png` and `public/proofgate-check.png` are that
  image split into layers (band 129,988 opaque pixels, check 23,005, the check region 266×213 at
  x=142, y=217), and the two layers together are the source pixel for pixel (checked by
  re-compositing them). The band halves meet in the 87-column gap at x=227…313, which is the
  middle of the canvas, so `clip-path: inset(0 50% 0 0)` still cuts inside the gap. One cycle is
  `--pg-load-cycle` (2.8 s): a 2 s
  story — the two halves of the band slide in from the sides and snap on the gap, the mark settles
  with a small squash, the green check pops in and six "click" strokes flash around it, the name
  rises and the track fills — then 0.3 s of fade-out and 0.5 s of empty screen. Nothing is shown
  during the first `--pg-load-delay` (0.2 s), so a page that answers immediately shows no splash at
  all. It is a `role="status"` block, the artwork and the track are decorative, and
  `prefers-reduced-motion` shows the finished screen, without motion or fade, until the page is
  ready. In dark mode the mark gets a light rim, because its navy half is almost the dark page
  colour. `/loading` (`src/app/loading/page.tsx`) shows the same screen on its own, so it can be
  opened at any time.

### Verified

- `tsc --noEmit -p tsconfig.json`, `tsc -p tsconfig.test.json`, **90 vitest tests** (API client with
  injected fetch, graph builder, trend maths, formatting, keyset cursors, SSE parsing, demo
  fixtures/schema).
- `next build` succeeds; `next start` returns **200** for `/`, `/login`, `/dashboard`,
  `/dashboard/memory`, `/dashboard/trends` with and without demo mode.
- **Live read path against the real server:** with `packages/server` running on the Docker Postgres
  and Redis and a seeded scan, the dashboard rendered the finding server-side (the finding title is
  in the 18 kB response, no "API unreachable"), which exercises the SSR fetch, the session cookie
  and the API contract together.
- Accessibility basics are in the markup (tablist/tabpanel with arrow keys, focusable attack-path
  steps, detail panel).
- The loading screen was sampled every ~80 ms in headless Chrome on the production build, light
  mode: the screen stays at opacity 0 for the first 0.2 s, fades in by ~0.37 s, the halves meet at
  ~1.08 s (overshoot +6.5 px at ~0.87 s), the word is in by ~1.33 s, the check by ~1.40 s, the click
  marks peak at ~1.40 s and are gone by ~1.73 s, the label is in by ~1.89 s with the track full, the
  screen is at 0.49 opacity at ~2.04 s and gone by ~2.57 s, and the story restarts ~2.8 s after it
  began. Reduced motion shows the finished screen with opacity 1 and no movement, still up after
  2.5 s. Stills at the click moment, the finished story and the fade-out were captured in light and
  dark mode.
- On a real navigation of the demo site the overlay is cut short, because Next.js removes it as
  soon as the page is ready: a direct load of `/dashboard` kept it in the DOM for about 0.6 s, and a
  link click from `/` to `/dashboard` reached only opacity 0.19 before the page took over (so fast
  navigations show no splash at all, which is what the 0.2 s delay is for).
- The streamed HTML of `/dashboard` carries the loading markup before the page resolves.
- Demo mode was walked end to end on the production build: `/`, `/login`, `/dashboard`,
  `/dashboard/memory` and `/dashboard/trends` all returned 200 and rendered the committed sample
  data with its banner. The 30-day "scans per day" chart now fits the card at 1280 px (it used to
  need a horizontal scroll, so the bars with data were off-screen).

### Not verified

- GitHub OAuth was not exercised: the session used for the live read path was a JWT signed with the
  development secret, not a real GitHub login.
- The verification SSE stream has never been driven by a real job in this environment, and no
  mutation (decision revoke, "Propose & Verify Fix") was performed from the browser.
- Server-side keyset pagination was only unit-tested (the live database had a single scan).
- No headless browser: React Flow hydration and node-click interaction were not visually verified;
  the server-rendered markup was.
- The engine's attack paths in the fixtures contain no `guard`/`sanitizer` step, so those renderer
  states are untested against real data.

## Milestone 7 — PR plane: Fastify + Postgres + Redis/BullMQ ✅

`packages/server` implements the frozen contract in `docs/API.md` (the Next.js dashboard of
milestone 8 consumes it).

- **Database:** `src/db/migrations/001_init.sql` follows the PRD schema — `users`, `repositories`,
  `repo_members`, range-partitioned `scans`/`findings` with monthly partitions created on demand,
  `decisions`, `outbox_events` with the partial index on pending rows; `migrate.ts` is idempotent.
- **Redis:** Lua `dedup.lua` supersedes a queued PR commit, `rate-limit.lua` is a sliding-window
  limiter, plus a repository policy cache and Pub/Sub fan-out for SSE.
- **Queues and workers:** BullMQ `pr-scan`, `sandbox-verify` and a dead-letter queue; a PR-scan
  worker runs the real `analyze()` in `range` mode, a sandbox worker drives `@proofgate/verifier`,
  and an outbox relay polls with `FOR UPDATE SKIP LOCKED`, exponential backoff and `dead` status.
- **HTTP:** every route in `docs/API.md`, RBAC per role, the documented error shape, GitHub OAuth
  with a `pg_session` JWT cookie, `/metrics` (Prometheus), `x-request-id` echoed on every response,
  and `POST /webhooks/github` verifying `x-hub-signature-256` with `crypto.timingSafeEqual` and
  answering `202` before anything is enqueued.
- Behaviour that goes beyond the document, recorded here: a non-`pull_request` event answers
  `202 { accepted: false, ignored: true }`; a webhook with no configured secret answers `401`
  (never enqueues); an OAuth `state` mismatch answers `401` instead of redirecting.

### Verified

- **131 tests, all passing** (green twice in a row and once with six CPU burners running),
  including real-service suites that actually ran against Postgres 16 and Redis 7:
  `pg-integration` (11), `redis-integration` (10), `bullmq-integration` (3), and `server-boot` (2)
  which spawns the built `dist/bin.js` — `--migrate-only` twice (idempotent), then a real HTTP boot
  answering `/api/health` with `db: up`/`redis: up`, `/metrics`, and `401` on `/api/repos`.
- **Live boot against the real services:** with a row seeded directly into Postgres and a session
  JWT signed with the development secret, a running server answered `/api/health`
  (`db: up`, `redis: up`), `/api/repos`, `/api/scans?repoId=…`, `/api/scans/:id` and
  `/api/scans/:id/sarif` with `200`, and `/api/repos` without a token with `401`. The seeded rows
  were deleted afterwards.

### Finding: a reconnected Pub/Sub subscriber can go permanently silent

This was a real defect, found by the fan-out test and reproduced on purpose.

- **Symptom.** A subscriber connection that errored while a `SUBSCRIBE` was in flight came back
  `ready` and then received nothing, ever. `PUBSUB NUMSUB` kept counting it, so the health signal
  used at the time (a subscriber count) reported a healthy channel.
- **Measured.** With a second connection in the loop under CPU load, 3 of 15 trials stalled
  permanently: `connect > error > close > reconnecting > connect > ready`, then zero messages. The
  error ioredis 5.11.1 emitted was `Connection in subscriber mode, only subscriber commands may be
  used` — ioredis rejects `INFO`/`CLIENT`/`SELECT` on a socket it believes is in subscriber mode,
  and that rejection tears the connection down again; its ready check itself is the trigger.
- **Root cause class.** Pub/Sub delivery on a socket is not proven by a command reply, and ioredis'
  `autoResubscribe` does not run when the socket dropped before it was ever `ready` (it only
  restores a saved `prevCondition`). Two concurrent `SUBSCRIBE` commands on one socket make the
  reply accounting worse: `DataHandler` only emits `message` while `condition.subscriber` is set,
  and inside that window a message is consumed as a command reply and dropped.
- **Fix, in `src/redis/pubsub.ts`.** A command reply is no longer treated as proof of delivery:
  1. `autoResubscribe` is disabled for the subscriber connection (`client.ts`) and every
     `SUBSCRIBE`/`UNSUBSCRIBE` is serialised through one promise chain, so two commands can never
     share a socket.
  2. Every live channel plus a private control channel is re-subscribed on `ready`.
  3. After subscribing, the bus publishes a ping on the control channel and waits for it to come
     back *on the subscriber socket*. If it does not arrive within 750 ms the socket is forced to
     reconnect (rate-limited to one per 2 s) and the cycle repeats. A successful check is trusted
     for 1 s, so a burst of SSE streams costs one ping; the flag is cleared the moment the socket
     closes, so a stale check can never vouch for a new socket.
  4. `stats()` exposes `channels`, `resubscribes`, `verifications`, `unhealthy` and `healthy`, so a
     stall is observable instead of silent.
- **Measured after the fix** (same harness, 20 trials, six CPU burners): 2 of 20 lost the very
  first publish — the loss window a transport without replay cannot close — and **0 of 20** lost a
  publish made after the bus verified itself. The suite is green on five consecutive runs under
  load.
- **What is still not guaranteed.** Messages published while the socket is down are lost; that is
  why every SSE route opens with a database snapshot. The verification proves the socket delivers,
  not that a specific channel was re-registered on a socket that reconnected between the
  `SUBSCRIBE` and its reply — that window is covered by the `ready` re-subscribe, not by the ping.

### Known gaps in milestone 7

- **No live GitHub App credentials.** Tokens, check runs, PR comments, tarball download and OAuth
  are exercised only through the injectable fetch; nothing was verified against api.github.com.
- Graceful shutdown cannot be asserted on Windows (Node cannot deliver a real `SIGTERM`); the boot
  test only asserts that the child stops.
- `analyze()` runs synchronously inside the scan worker, which blocks the event loop for its duration.
- The sandbox worker's tests end in `SKIPPED` — no provider can synthesise a patch for the fixtures —
  so no server-side `VERIFIED` path is proven end to end.
- The boot test runs with `RUN_WORKERS=false` so it does not consume from the shared queue.

## Milestone 9 — Docker sandbox + deployment artefacts ✅

- `DockerSandbox` (`packages/verifier/src/sandbox/docker-sandbox.ts`) implements the same
  `SandboxRunner` as the worktree sandbox with the PRD hardening: `--network=none --memory=512m
  --cpus=0.5 --pids-limit=64 --read-only`, read-only workspace, `/tmp` + `/scratch` as tmpfs, a
  sanitized environment and argv arrays only (nothing is interpolated into a shell). The workspace is
  exported outside the repository, so a running verification never dirties `git status`; stale
  containers and workspaces are reaped like the worktree ones.
- Dependencies are warmed into a named volume keyed by the lockfile hash (`proofgate-deps-<sha256>` —
  a colon is not legal in a Docker volume name); the seed is the only step with network access and a
  failed seed is reported, not hidden.
- `proofgate fix --sandbox <git|docker>` selects the runner (default `git`).
- `deploy/` holds `Dockerfile.server`, `Dockerfile.web`, `compose.prod.yml`, `.env.example` and a
  runbook. A root `.dockerignore` keeps the build context to a few MB.

### Verified

- **14 Docker tests, all executed** (daemon and image available): availability, prepare/exec/destroy,
  host repository untouched, staged diff, sanitised environment, **network isolation** (an outbound
  fetch fails; loopback still works), **read-only root and workspace**, timeout → `docker kill` +
  removal, reaping, warm-volume miss → seed → hit, and an end-to-end `VERIFIED` through the real
  `verifyFinding()` with an injected mock provider. The CLI flag reaches `VERIFIED` too.
- Package suites: verifier **73 tests**, CLI **38 tests** — both green under typecheck.
- Images build and run as the unprivileged `node` user: server 407 MB, web 440 MB; a migration from
  the server container applied `001_init.sql` against a temporary Postgres, and the web container
  answered `200`.

### Measured cost of isolation

| sandbox | wall (2 runs) | prepare | exploit-before | exploit-after | cleanup |
| --- | --- | --- | --- | --- | --- |
| git worktree | 2.37 s / 2.12 s | 0.29 / 0.30 s | 0.75 / 0.75 s | 0.49 / 0.51 s | 0.19 / 0.10 s |
| docker | 15.56 s / 9.73 s | 4.10 / 3.52 s | 5.09 / 1.44 s | 2.34 / 1.17 s | 0.92 / 0.53 s |

Docker verification is roughly 4–7× slower: container start (≈3.5–4 s) plus ~1–5 s per `docker exec`.

### Known gaps in milestone 9

- **The compose stack was never brought up.** Web + server + Redis together were not run as one
  stack — only the migration path and a standalone web container were exercised. The dashboard *is*
  deployed, on Serverpod Cloud, but as a static export with sample data (see below), not as this
  compose stack.
- On Docker, the dependency volume lives inside the container, so `verify-loop`'s host-side probe
  for `node_modules/typescript/bin/tsc` cannot see it: TypeScript repositories are labelled
  `TYPE_AND_RESCAN_VERIFIED` rather than `VERIFIED`.
- The pnpm dependency-seeding branch is implemented but only the npm branch is covered by a test.
- The reaper only protects sandboxes owned by the same instance; a concurrent instance's container
  older than the 10-minute TTL can be reaped.
- The images are not slim in absolute terms (bookworm-slim base).

## Deployment: Vercel front end + Render API ✅

**Live:** <https://proofgate-pi.vercel.app> (Vercel project `proofgate`, root directory
`packages/web`) — the real ProofGate API behind it on Render:
<https://proofgate-api-ashutosh-qsen.onrender.com>. The procedures are in
`docs/DEPLOY-VERCEL.md` and `docs/DEPLOY-RENDER.md`.

Serverpod Cloud can only run Dart, so the Node half of ProofGate had nowhere to run on it. This
deployment is the same application as local development: the Next.js app (server-rendered pages,
client components and the same-origin API proxy) on Vercel, and the Fastify API with Postgres, Redis
and the workers on Render.

- The Vercel app forwards `/api/**` to `PROOFGATE_API_URL` — `/api/gate-proxy/**` for the dashboard's
  client components, everything else (sign-in, OAuth callback, logout) through a new catch-all route
  `src/app/api/[...path]/route.ts`. Both share `src/lib/api-forward.ts`, which returns upstream
  redirects instead of following them, forwards `location` / `www-authenticate` / `retry-after` /
  `content-disposition`, streams `text/event-stream` bodies and drops a `Domain=` attribute from
  `Set-Cookie`, so the session cookie belongs to the Vercel host and the server-rendered pages read
  it. The login page links to the same-origin `/api/auth/github/login`.
- The Render blueprint (`render.yaml`) runs the API on the **free** plans — this account has no
  payment method — and was applied with the Render CLI (`render blueprints create` + `approve`),
  not the dashboard. It syncs on every push to `main`.
- The free Key Value tier refuses on-disk persistence, so the queue lives in memory; the free web
  service sleeps after 15 idle minutes; the free Postgres instance is deleted after 30 days.

### Verified

- Vercel: production alias `https://proofgate-pi.vercel.app`; two deploys, the first uploading for
  69.6 s and building for 48.4 s, later ones about 9 s / 33 s with a warm cache.
- Render: the API deploy of `f0865678` went live in 25 s (build included in the earlier 82 s deploy
  of `93eb3e0a`); the logs show `proofgate-server listening` and `/api/health` answering `200` with
  `{"ok":true,"db":"up","redis":"up","version":"0.1.0"}` — migrations ran against the Render Postgres
  and Redis is connected.
- Through the front door: `/`, `/dashboard`, `/dashboard/memory`, `/dashboard/trends` and `/login`
  answer `200`, an unknown path answers `404`; `/api/health` returns the API's own health JSON;
  `/api/gate-proxy/api/repos` without a session returns the API's own
  `401 {"error":{"code":"unauthorized",...}}`.

### Limits

- **No GitHub App exists yet.** The Render service has no `GITHUB_APP_ID` / `GITHUB_PRIVATE_KEY` /
  `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` / `GITHUB_WEBHOOK_SECRET`, so `/api/auth/github/login`
  answers `500` and no sign-in, installation sync, webhook or scan has been exercised on the
  deployed pair (`docs/DEPLOY-RENDER.md` §1 and §3 list the fields and the variables).
- **The Vercel project is not connected to Git** — a deploy is `vercel deploy --prod` from the
  repository root.
- **No real pull request was scanned end to end** on this deployment.

## Deployment: the console in hosted mode ✅

**Live:** <https://proofgate-console-ashutosh-4vkj.onrender.com> (Render service
`proofgate-console-ashutosh-4vkj`, free plan, Frankfurt) — the console from the screenshot as a public
site. `render.console.yaml`, built from `deploy/Dockerfile.console`; the procedure and the limits
are in `docs/DEPLOY-CONSOLE.md`. The page asks for the generated `PROOFGATE_CONSOLE_TOKEN`
(Render → the service → **Environment**).

- Hosted mode keeps every route that reads the server's own disk out of reach: a visitor can only
  scan a folder they uploaded or a public repository they asked to clone, and only while their
  session is open (see the hosted-mode paragraph above).
- The service is on the free plan: it sleeps after 15 idle minutes and its disk is ephemeral.
- **The front page is the console:** `PROOFGATE_CONSOLE_URL` on the Vercel project makes
  `https://proofgate-pi.vercel.app/` answer `307` with
  `location: https://proofgate-console-ashutosh-4vkj.onrender.com/`
  (`packages/web/src/middleware.ts`, 5 tests). `/?home`, `/dashboard` and `/login` still answer
  `200`, `/api/health` still forwards to the API and `/api/gate-proxy/api/repos` still answers the
  API's `401`; an unknown path answers `404`. Unset the variable to bring the landing page back
  (`docs/DEPLOY-VERCEL.md`).

### Verified

- Deployed service: `/api/health` answers `200 {"ok":true,…,"hosted":true}` and `/api/meta` reports
  `retentionHours: 6`; without a session `/api/scan` and `/api/roots` answer `401`, a wrong token
  answers `401`; `/api/browse`, `/api/locate` and `/api/decide` answer `404`; a scan of `/etc`
  answers `403`. Uploading `benchmarks/fixtures/express-vuln` (16 files, 8 714 bytes) and scanning it
  returned 14 files read, 21 findings (11 critical, 4 high, 6 medium) and `BLOCK` — the same result
  as the local console — with `/api/tree`, `/api/file`, `/api/history` and `/api/report` answering
  `200`; cloning `octocat/Hello-World` returned 28 files and 26 661 bytes; sign-out answered `200`
  and `/api/roots` `401` afterwards.
- In headless Chrome against the deployed URL: token bar, `List…`, upload → scan → findings, Attack
  graph, Files, Plain language, CI snippet, Scan history and a clone from a link all worked, and
  `Accept with reason…` was not rendered.
- Locally, before the deployment, the same flow was exercised against `PROOFGATE_CONSOLE_HOSTED=1`
  on port 4173.
- `packages/console/test/hosted.test.ts` asserts the token, the disabled routes, the session-owned
  roots, the per-session history, the scan budget, sign-out deleting what the session brought and
  the retention reaper.

## Serverpod Cloud deployment ✅ (sample data)

**Live:** <https://proof-gate.serverpod.space/> — Serverpod Cloud project `proof-gate`, region Europe.
The procedures are in `docs/DEPLOY-SERVERPOD.md` (front door) and `docs/DEPLOY-RENDER.md` (the Node
API behind it). `GET /console` on this deployment answers `302` to the hosted console
(`PROOFGATE_CONSOLE_URL`); the console itself cannot run here — Cloud runs Dart and the console is a
Node server.

Serverpod Cloud runs Dart and ProofGate is TypeScript, so the deployed server
(`serverpod/proofgate_server`) is the public front door rather than the gate. It serves one of two
static exports of `packages/web`, chosen by the Cloud variable `PROOFGATE_API_URL`:

- unset → `assets/web`, the demo export (47 files, 1,518,256 bytes): committed sample data with the
  banner, `/api/gate-proxy/**` answered from `assets/demo-api` (20 recorded answers, 21 files,
  156,622 bytes — not re-implemented in Dart), mutations `403`, other `/api/**` paths `503`;
- set → `assets/web-live`, the live export (47 files, 1,330,629 bytes): the pages read the real API in
  the browser, and `/api/**` is forwarded to it, including `text/event-stream` bodies.

`GET /healthz` reports the mode and which export is being served (`"site":"demo"|"live"`).

The live application was not changed for this: `packages/web/scripts/lib/static-export.mjs` builds a
copy of the sources (`.demo-export/` and `.live-export/`, git-ignored) with `src/app/api` removed,
`force-dynamic` switched to `force-static` and `output: 'export'`, `trailingSlash: true`. The live
export additionally sets `NEXT_PUBLIC_PROOFGATE_BROWSER_DATA=1`, so each page renders a client
component that runs the same loader the server-rendered page runs (`src/lib/loaders.ts`) through the
same-origin proxy; without it a static page has no server to read the session cookie.

### Verified

- Deployment of `68b1d4d0` (the first one shipping both exports): upload 1.8 MB, Cloud build 152 s,
  rollout 132.2 s, all successful. The deployment before it — `0e867e71-6a55-4121-934d-02026b430cbf`,
  demo only — was upload 930 kB, Cloud build 141 s, rollout 108 s.
- Live (demo mode): `/`, `/dashboard`, `/dashboard/memory`, `/dashboard/trends`, `/loading` and
  `/login` all answer `200`; `/healthz` answers
  `{"ok":true,"service":"proofgate-serverpod","mode":"demo","site":"demo","demoAnswers":20,"siteFiles":47}`;
  `/api/gate-proxy/api/scans` answers `200 application/json` (835 bytes) and
  `/api/gate-proxy/api/scans/scan-demo-1/sarif` answers `200 application/sarif+json` (20,030 bytes);
  a mutation answers `403`; `/nope` answers the export's `404.html`.
- A headless Chrome run against the live site (home → link click to the dashboard → select the second
  scan → memory, trends, login, loading) made 115 requests with one proxy call
  (`200 /api/gate-proxy/api/scans/scan-demo-2`), no failed status, no network failure and no console
  error; every data page carried the "Sample data — not your repository" banner.
- **Live mode against a stand-in API** (locally; the real API needs Postgres and Redis, which are not
  available here): `/healthz` reports `"mode":"gateway","site":"live"`; `/api/auth/github/login`
  answers `302` with `location` and the state cookie, the callback answers `302 /dashboard` with
  `pg_session`, a wrong state answers `401`; headless Chrome signed in through that chain and then
  selected a second scan, revoked a decision (`PATCH`, "Decision … is now revoked"), read trends (30
  day bars, 10 CWE rows, 3 SARIF links) and ran a verification whose stream rendered four progress
  events — 133 requests, no failed status, no console error.
- **Live mode on the public deployment** (the switch itself): `PROOFGATE_API_URL` was pointed at a
  temporary tunnel in front of the same stand-in API and the project restarted; `/healthz` answered
  `{"mode":"gateway","site":"live","siteFiles":47}`, and a headless Chrome run against
  `https://proof-gate.serverpod.space` signed in through the redirect chain, listed 3 scans, selected
  the second, revoked a decision (`PATCH` `200`, "Decision decision-demo-active is now revoked."),
  read trends (30 day bars, 10 CWE rows, 3 SARIF links) and ran a verification whose stream rendered
  all four progress events — 134 requests, no failed status, no console error. With the upstream
  stopped, `/api/gate-proxy/api/health` answered `502 text/html` (2,275 bytes, Serverpod's page). The
  tunnel coalesced the four events into one delivery, so incremental streaming through Cloud's edge is
  still unproven; locally the gateway delivers them as four chunks (273 / 373 / 622 / 917 ms). The
  variable was then unset and the project restarted (deployment
  `c964f096-febc-476a-9826-78291f23be23`), which restored demo mode with identical measurements.
- Demo mode was re-checked in the same build: all pages `200`, proxy `200`, mutation `403`, `/nope`
  `404`.
- Locally (`dart run bin/main.dart`, port 8082): mutations answer `403` with the demo API's read-only
  message, a non-proxy `/api/**` path answers `503`, a path that tries to leave the export answers
  `404`, `HEAD` works and `/_next/static/**` is served `public, max-age=31536000, immutable`.
- `dart analyze` is clean on the workspace.

### Two defects the deployment work exposed, both fixed

1. **The gateway followed upstream redirects.** `package:http` follows them by default, so the
   `302` from `/api/auth/github/login` was chased inside the server and the browser received whatever
   the next hop answered (`401`) instead of the redirect. `followRedirects` is now off and
   `location` is forwarded.
2. **Nothing ever wrote `repo_members`.** Repositories are created by the pull-request webhook and
   `GET /api/repos` joins on membership, so a freshly deployed server answered an empty list and
   `403` on every repository route — login worked and the dashboard looked broken. The OAuth callback
   now syncs the installations and repositories the signed-in user may access
   (`src/github/installations.ts`), recording the role GitHub reports for that user; a sync failure
   never breaks a sign-in. `GitHubClient` also accepts a private key whose newlines were escaped for
   an environment variable.

### Limits

- **Sample data until an API is configured.** The real ProofGate API is not deployed anywhere public
  yet, so the live site shows the committed demo fixtures and refuses every mutation with `403`.
  Gateway mode was exercised against a stand-in API only — locally and once on the public deployment
  through a temporary tunnel — never against the real API; the Render blueprint (`render.yaml`) was
  written but never applied.
- **Cloud's edge replaces 5xx bodies.** `/api/health` returns the Dart JSON locally, but live it
  returns Serverpod's own `503 Service Unavailable` HTML page (2,269 bytes); a gateway `502` comes back
  the same way (measured: `502 text/html`, 2,275 bytes).
- **Webhooks are not proxied** — only `/api/**` is forwarded, so the GitHub App webhook has to point
  at the API host.
- **Starter plan.** Compute small — 256 MB, 0–1 podlets, scale to zero, so the first request after an
  idle period takes a few seconds. The Cloud database (small, 1024 MB / 2 GB storage) exists but is
  unused; the trial ends 2027-01-24.
- **No Serverpod endpoints.** The server registers three web routes and no `Endpoint` methods, so
  `proofgate_client` carries only the generated protocol.
- **The assets are committed** (about 3.5 MB) so a deploy reproduces what is live; they must be
  rebuilt with `node scripts/serverpod/build-assets.mjs` after any change to `packages/web`.

## Test totals

`pnpm test` builds and then runs these one package at a time (`--workspace-concurrency=1`): running
them in parallel made Vitest workers die on Windows, and a failure now names its package.

| Suite | Command | Tests |
| --- | --- | --- |
| core | `pnpm --filter @proofgate/core run test` | 111 |
| core resilience | `pnpm test:resilience` | 38 |
| types | `pnpm --filter @proofgate/types run test` | 12 |
| verifier | `pnpm --filter @proofgate/verifier run test` | 73 |
| lsp | `pnpm --filter @proofgate/lsp run test` | 50 |
| vscode-ext | `pnpm --filter proofgate-vscode run test` | 27 |
| server | `pnpm --filter @proofgate/server run test` | 140 |
| web | `pnpm --filter @proofgate/web run test` | 106 |
| console | `pnpm --filter @proofgate/console run test` | 168 |
| cli | `pnpm --filter proofgate run test` | 38 |

## What is still not built

All ten PRD milestones now exist in this repository. What remains, in order of value:

| Item | Why it is not here |
| --- | --- |
| Express recogniser support for `require('express').Router()`, factory mounts and routers received as function parameters | diagnosed and reproduced in milestone 10; it is the dominant recall loss on real repositories |
| Deploying the real API (`packages/server` + Postgres + Redis) | deployed on Render (`docs/DEPLOY-RENDER.md`); what is missing is the GitHub App: no credentials, so no sign-in, installation sync, webhook or real pull request has been scanned on it |
| Live GitHub App verification | no App credentials; every GitHub call is tested through an injected fetch |
| A real editor session for milestone 6 | no VS Code host here; the extension host is type-checked, the language server is exercised over a real connection |
| k6 load test | k6 is not installed; `benchmarks/k6-webhook-load.js` is unexecuted |
| Precision / false-positive measurement | the benchmark runner measures recall against curated ground truth only |
| Packaging and publishing (npm, VS Code Marketplace, GitHub Marketplace) | outside this environment |
