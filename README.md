# ProofGate

Deterministic, context-aware security gate for JavaScript/TypeScript backends — it **proves** a vulnerability with a failing exploit test and **proves** the fix with a passing one.

> Status: milestones 1–2 of the PRD are implemented (monorepo + frozen contracts, offline analysis engine). See `docs/STATUS.md` for what is real today versus planned.

## Quick start

```bash
pnpm install
pnpm build          # tsc -b across packages
pnpm test           # unit + fixture tests
pnpm typecheck      # build + type-check sources and tests
```

Scan a repository from Node:

```ts
import { analyzeRepo, analyzeStagedDiff } from '@proofgate/core';

const result = analyzeStagedDiff({ rootDir: process.cwd() });
console.log(result.gateStatus, result.findings.length, `${result.durationMs}ms`);
```

Or open the local console and click through the findings:

```bash
pnpm build
node packages/console/dist/bin.js 4173   # http://127.0.0.1:4173
```

## Packages

| Package | Purpose |
| --- | --- |
| `@proofgate/types` | Frozen shared contracts (IR, findings, decisions, verification, events) + zod schemas |
| `@proofgate/core` | Offline analysis engine: TypeScript Compiler API, CFG, taint, summaries, rules |
| `@proofgate/verifier` | Sandbox `FAIL -> PATCH -> PASS` verification + bounded advisory AI *(milestone 5)* |
| `proofgate` (CLI) | `npx proofgate` commands and the pre-commit hook *(milestone 4)* |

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
                              rules ──► findings ──► gate (BLOCK / WARN / PASS)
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
