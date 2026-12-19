# Implementation status

Honest ledger of what exists today versus what the PRD plans. Nothing here is aspirational.

## Milestone 1 — monorepo + frozen contracts ✅

- `pnpm` workspace, `tsconfig.base.json`, project references, CI workflow, `docker-compose.yml` (Postgres 16 + Redis 7, only needed from milestone 7).
- `@proofgate/types`: IR, findings, decisions, verification, events, config, scan contracts plus zod twins.
- Guard test: `AdvisoryResultSchema` **rejects** `suppress`, `cvssOverride` and `gateAction` — the AI cannot veto a finding.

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
| Rules: `sqli`, `nosqli`, `auth`, `cmd-exec` | `src/analysis/rules/*` | working |
| Deterministic CVSS 3.1 | `src/analysis/cvss.ts` | working |
| Canonical AST hashing | `src/memory/ast-normalizer.ts` | working |
| Bounded diff context planner (bidirectional BFS) | `src/analysis/context-planner.ts` | working |

### Measured on the fixtures

- Express fixture (8 files, 9 routes): 5 findings, 0 false positives on the safe variants; full scan ≈ 450 ms, staged scan 130–280 ms.
- Next.js fixture (5 files, 3 routes): 4 findings; the guarded + parameterised route produces none.

### Known limitations (deliberate, documented in code)

- `switch` clauses are treated as parallel branches (no fall-through modelling).
- Callbacks are analysed one level deep (cap of 3) with all parameters tainted.
- Taint through unresolved external functions is propagated as pass-through.
- `noLib` is enabled: ProofGate resolves symbols, it does not type-check application code.

## Interactive console (pulled forward from milestone 8) ✅

`packages/console` — a dependency-free local web UI over the **real** engine.

- Node HTTP server bound to `127.0.0.1`; the UI only renders, the engine computes.
- Views: gate verdict + counters, filterable finding list (severity / gate action / rule / text),
  finding detail (CWE, CVSS vector, status, AST hash), **interactive attack path**
  (route → source → call chain → sink, click a step for its details), evidence,
  remediation, and the context budget (which files were analysed and why).
- `POST /api/scan` runs `analyze()` for full or staged mode; static assets are served
  with path-traversal protection.
- 10 server tests (health, meta, static, traversal rejection, scan, rule filter, bad input).

```bash
pnpm build
node packages/console/dist/bin.js 4173      # http://127.0.0.1:4173
```

Known limits: scanning is synchronous (a slow repository blocks the request), and the
console has no authentication — it must stay on localhost. The Next.js + React Flow
dashboard from the PRD remains milestone 8.

## Not built yet

| Milestone | Content |
| --- | --- |
| 3 | Remaining 6 rules (ssrf, path-traversal, redirect, idor, secrets, config), SARIF/Markdown reporters, AST cache, decision memory with drift |
| 4 | CLI + pre-commit hook |
| 5 | Sandbox verifier (`FAIL -> PATCH -> PASS`), advisory AI providers |
| 6 | LSP + VS Code extension |
| 7 | Fastify server, Postgres, Redis/BullMQ, GitHub PR bot |
| 8 | Next.js dashboard |
| 9 | Docker sandbox + deployment |
| 10 | Benchmarks, resilience suite, k6 |
