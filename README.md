# ProofGate

Deterministic, context-aware security gate for JavaScript/TypeScript backends — it **proves** a vulnerability with a failing exploit test and **proves** the fix with a passing one.

> Status: all ten PRD milestones exist in this repository — monorepo + frozen contracts, offline analysis engine, ten rules with SARIF/Markdown reporters, AST cache + decision memory + resilience suite, CLI with the pre-commit hook, sandbox verifier and bounded advisory AI, language server + VS Code extension, the Fastify/Postgres/BullMQ PR plane, the Next.js dashboard, the Docker sandbox with deployment artefacts, and the benchmark runner. `docs/STATUS.md` is the honest ledger: what was measured, what is **not** verified (no live GitHub App, no cloud deployment, no editor session, no k6 run) and the known recall gap on real repositories.

## Quick start

```bash
pnpm install
pnpm build                # tsc -b across packages
pnpm test                 # unit + fixture tests
pnpm test:resilience      # chaos suite (broken syntax, cycles, corrupt cache, non-git, …)
pnpm typecheck            # build + type-check sources and tests
```

Scan a repository from Node:

```ts
import { analyzeRepo, analyzeStagedDiff, toSarif, toMarkdown } from '@proofgate/core';

const result = analyzeStagedDiff({ rootDir: process.cwd() });
console.log(result.gateStatus, result.findings.length, `${result.durationMs}ms`);

const sarif = toSarif(result);          // SARIF 2.1.0
const comment = toMarkdown(result);     // idempotent PR comment
```

Record a decision so a reviewed finding stops gating (it resurfaces automatically when the code changes):

```ts
import { DecisionStore } from '@proofgate/core';

const store = DecisionStore.open('.proofgate/decisions.json');
store.add({
  ruleCwe: finding.cwe,
  filePath: finding.filePath,
  symbolName: finding.symbolName,
  astHash: finding.astHash,
  decisionType: 'accepted_risk',
  rationale: 'internal-only endpoint, mTLS in front of it',
  decidedBy: 'you',
});
store.save();
```

Or open the local console and click through the findings:

```bash
pnpm build
node packages/console/dist/bin.js 4173   # http://127.0.0.1:4173
```

Or use the CLI:

```bash
node packages/cli/dist/bin.js init                     # .proofgate/config.json + empty decision store
node packages/cli/dist/bin.js scan --staged             # pre-commit scan
node packages/cli/dist/bin.js scan --full --sarif out.sarif
node packages/cli/dist/bin.js decide <finding-id> --rationale "internal, mTLS in front"
node packages/cli/dist/bin.js hook install              # gate every commit
```

Verify a fix — the exploit test must fail before the patch and pass after it:

```bash
node packages/cli/dist/bin.js scan --json                                   # pick a finding id
PROOFGATE_LLM=ollama node packages/cli/dist/bin.js fix <finding-id> --explain
node packages/cli/dist/bin.js fix <finding-id> --apply                       # only ever applies a verified patch
```

With no provider configured (`PROOFGATE_LLM` unset) `fix` reports `SKIPPED`
instead of inventing a patch; set `PROOFGATE_LLM=ollama` for a local model or
`PROOFGATE_LLM=gemini` with `GEMINI_API_KEY`. Add `--sandbox docker` to verify in
a hardened container (`--network=none`, read-only root) instead of a git worktree.

Run the PR plane and the dashboard (the HTTP contract is `docs/API.md`):

```bash
docker compose up -d                     # Postgres 16 + Redis 7
pnpm build
node packages/server/dist/bin.js         # http://127.0.0.1:8080  (webhooks, workers, /metrics)
pnpm --filter @proofgate/web run build && pnpm --filter @proofgate/web run start   # http://127.0.0.1:3000
PROOFGATE_DEMO=1 pnpm --filter @proofgate/web run start                           # labelled sample data
```

Measure it (clones a pinned corpus on first run and writes `benchmarks/out/report.md`):

```bash
node benchmarks/run-benchmarks.cjs
node benchmarks/adversarial-llm-eval.cjs
node scripts/load-webhooks.cjs --server-bin packages/server/dist/bin.js --concurrency 500 --duration 30
```

## Packages

| Package | Purpose |
| --- | --- |
| `@proofgate/types` | Frozen shared contracts (IR, findings, decisions, verification, events) + zod schemas |
| `@proofgate/core` | Offline analysis engine: TypeScript Compiler API, CFG, taint, summaries, ten rules, reporters, AST cache, decision memory |
| `@proofgate/console` | Dependency-free local web UI over the engine |
| `@proofgate/verifier` | Sandbox `FAIL -> PATCH -> PASS` verification (git worktree or Docker) + bounded advisory AI |
| `@proofgate/lsp` | Language server: debounced single-flight scans on save, diagnostics, verified-fix CodeAction |
| `proofgate-vscode` | VS Code / Cursor extension: status bar, attack-path tree, crash watchdog |
| `@proofgate/server` | PR plane: Fastify webhooks + OAuth, Postgres, Redis/BullMQ workers, outbox relay, SSE, metrics |
| `@proofgate/web` | Next.js dashboard: attack-path graph, context budget, live verification, decision memory, trends |
| `proofgate` (CLI) | `npx proofgate` commands, the pre-commit hook and `fix` |

Deployment artefacts live in `deploy/` (`Dockerfile.server`, `Dockerfile.web`, `compose.prod.yml`); nothing is deployed to a cloud host from this repository.

## How the engine works

```
discover files ──► ts.Program ──► FileIR (routes, functions, imports, sinks)
                                     │
                     express 2-pass router mounting + Next.js recognizer
                                     │
                        call graph ──► Tarjan SCC ──► bottom-up summaries
                                     │
       route entry taint ──► CFG worklist (K = 10, widening) ──► sink hits
                                     │
                              rules ──► findings ──► decision memory ──► gate
                          (AST-hashed, drift-aware)        │
                                                            ▼
                                           SARIF 2.1.0 / PR comment
```

Design rules that never change:

- **The AI advises, the engine decides.** `AdvisoryResult` has no `suppress` or `cvssOverride` field, and the zod schema is `.strict()`.
- **Unknown is not safe.** Anything the analysis cannot resolve widens to `UNKNOWN` and is reported as `needs_human_review`.
- **Every path is POSIX and repo-relative**, so Windows and Linux produce identical cache keys and finding ids.

## Benchmarks fixtures

`benchmarks/fixtures/express-vuln` and `benchmarks/fixtures/next-vuln` are deliberately vulnerable apps used to measure recall and false positives:

```bash
node scripts/smoke.cjs benchmarks/fixtures/express-vuln
```
