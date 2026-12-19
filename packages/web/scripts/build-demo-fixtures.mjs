/**
 * One-off generator for the committed demo fixtures in `src/demo/`.
 *
 * The dashboard's demo mode must not invent findings, so every finding,
 * attack path, context trace and scan duration in `src/demo/` is copied from a
 * **real** `@proofgate/core` run:
 *
 *   scan-demo-1  `analyzeRange` on a throw-away git copy of
 *                `benchmarks/fixtures/express-vuln` whose head commit adds an
 *                unauthenticated, string-interpolated SQL route.
 *   scan-demo-2  `analyzeRange` on the same copy whose head commit adds the
 *                parameterised, auth-guarded variant of that route.
 *   scan-demo-3  `analyzeRepo` (full scan) of `benchmarks/fixtures/next-vuln`.
 *
 * Decisions and verification jobs are *sample records*: they are written by
 * hand below so the memory tab and the verification runner have something to
 * render, and the UI labels them as sample data.
 *
 * Usage (from `packages/web`, after the workspace has been built):
 *
 *   node scripts/build-demo-fixtures.mjs
 *
 * Nothing outside `src/demo/` is written.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const core = require(path.join(repoRoot, 'packages', 'core', 'dist', 'index.js'));

const OUT_DIR = path.join(here, '..', 'src', 'demo');

function git(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'ProofGate demo fixtures',
      GIT_AUTHOR_EMAIL: 'demo@proofgate.invalid',
      GIT_COMMITTER_NAME: 'ProofGate demo fixtures',
      GIT_COMMITTER_EMAIL: 'demo@proofgate.invalid',
    },
  })
    .toString()
      .trim();
}

function copyFixture(fixture, target) {
  fs.rmSync(target, { recursive: true, force: true });
  fs.mkdirSync(target, { recursive: true });
  for (const entry of fs.readdirSync(path.join(repoRoot, 'benchmarks', 'fixtures', fixture), {
    withFileTypes: true,
  })) {
    if (entry.name === 'node_modules') continue;
    fs.cpSync(
      path.join(repoRoot, 'benchmarks', 'fixtures', fixture, entry.name),
      path.join(target, entry.name),
      { recursive: true },
    );
  }
}

const VULNERABLE_ROUTE = `const express = require('express');
const { query } = require('../db');

const router = express.Router();

/** Helper so the taint has to travel through one more function. */
function buildSortClause(column) {
  return \`ORDER BY \${column}\`;
}

// VULNERABLE (CWE-89): request data interpolated into SQL, route is unauthenticated.
router.get('/reports', async (req, res) => {
  const sql = \`SELECT * FROM reports \${buildSortClause(req.query.sort)}\`;
  const result = await query(sql);
  return res.json(result.rows);
});

module.exports = router;
`;

const SAFE_ROUTE = `const express = require('express');
const { authMiddleware } = require('../middleware/auth');
const { query } = require('../db');

const router = express.Router();

const SORT_COLUMNS = new Set(['created_at', 'title']);

// SAFE: auth guard on the route, allow-listed sort column, parameterised filter.
router.get('/reports', authMiddleware, async (req, res) => {
  const column = SORT_COLUMNS.has(req.query.sort) ? req.query.sort : 'created_at';
  const result = await query(\`SELECT * FROM reports ORDER BY \${column} WHERE id = $1\`, [
    req.query.id,
  ]);
  return res.json(result.rows);
});

module.exports = router;
`;

function prepareRepo(fixture, newRouteSource) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-demo-'));
  copyFixture(fixture, root);
  git(root, ['init', '-q', '-b', 'main']);
  git(root, ['add', '-A']);
  git(root, ['commit', '-q', '-m', 'base']);
  fs.writeFileSync(path.join(root, 'src', 'routes', 'reports.js'), newRouteSource);
  const appPath = path.join(root, 'src', 'app.js');
  const app = fs.readFileSync(appPath, 'utf8');
  fs.writeFileSync(
    appPath,
    app
      .replace(
        "const filesRouter = require('./routes/files');",
        "const filesRouter = require('./routes/files');\nconst reportsRouter = require('./routes/reports');",
      )
      .replace(
        "app.use('/api/files', filesRouter);",
        "app.use('/api/files', filesRouter);\napp.use('/api/reports', reportsRouter);",
      ),
  );
  git(root, ['add', '-A']);
  git(root, ['commit', '-q', '-m', 'head']);
  return root;
}

/** Deterministic, obviously-fake timestamps so the committed file is stable. */
const SCAN_TIMES = {
  'scan-demo-1': '2026-12-17T09:14:00.000Z',
  'scan-demo-2': '2026-12-18T11:02:00.000Z',
  'scan-demo-3': '2026-12-19T08:40:00.000Z',
};

const SAMPLE_COMMIT_SHA = {
  'scan-demo-1': '1111111111111111111111111111111111111111',
  'scan-demo-2': '2222222222222222222222222222222222222222',
  'scan-demo-3': '3333333333333333333333333333333333333333',
};

function toSummary(id, repoId, result, overrides = {}) {
  const counts = { block: 0, warn: 0 };
  for (const finding of result.findings) {
    if (finding.gateAction === 'BLOCK') counts.block += 1;
    else if (finding.gateAction === 'WARN') counts.warn += 1;
  }
  return {
    id,
    repoId,
    prNumber: null,
    commitSha: SAMPLE_COMMIT_SHA[id],
    triggerType: 'manual',
    gateStatus: result.gateStatus,
    durationMs: result.durationMs,
    filesRead: result.filesRead,
    countBlock: counts.block,
    countWarn: counts.warn,
    createdAt: SCAN_TIMES[id],
    ...overrides,
  };
}

/* ------------------------------------------------------------------ runs */

const repoId = 'repo-demo-express';

const vulnerableRepo = prepareRepo('express-vuln', VULNERABLE_ROUTE);
const prScan = core.analyzeRange({ rootDir: vulnerableRepo, baseRef: 'HEAD~1', headRef: 'HEAD' });

const safeRepo = prepareRepo('express-vuln', SAFE_ROUTE);
const safeScan = core.analyzeRange({ rootDir: safeRepo, baseRef: 'HEAD~1', headRef: 'HEAD' });

const nextRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-demo-'));
copyFixture('next-vuln', nextRoot);
const nextScan = core.analyzeRepo({ rootDir: nextRoot });

fs.rmSync(vulnerableRepo, { recursive: true, force: true });
fs.rmSync(safeRepo, { recursive: true, force: true });
fs.rmSync(nextRoot, { recursive: true, force: true });

/* --------------------------------------------------- sample patch + jobs */

/** Real unified diff between the vulnerable and the fixed route. */
const diffDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-demo-diff-'));
fs.mkdirSync(path.join(diffDir, 'a', 'src', 'routes'), { recursive: true });
fs.mkdirSync(path.join(diffDir, 'b', 'src', 'routes'), { recursive: true });
fs.writeFileSync(path.join(diffDir, 'a', 'src', 'routes', 'reports.js'), VULNERABLE_ROUTE);
fs.writeFileSync(path.join(diffDir, 'b', 'src', 'routes', 'reports.js'), SAFE_ROUTE);
const diffResult = spawnSync(
  'git',
  ['diff', '--no-index', '--no-prefix', '--', 'a/src/routes/reports.js', 'b/src/routes/reports.js'],
  { cwd: diffDir, encoding: 'utf8' },
);
if (!diffResult.stdout || diffResult.stdout.trim().length === 0) {
  throw new Error(`could not build the sample patch: ${diffResult.stderr ?? 'no output'}`);
}
const samplePatch = diffResult.stdout;
fs.rmSync(diffDir, { recursive: true, force: true });

const sqliFinding =
  prScan.findings.find(
    (f) => f.ruleId === 'sqli' && f.attackPath.some((step) => step.filePath.endsWith('reports.js')),
  ) ?? prScan.findings.find((f) => f.ruleId === 'sqli' && f.status === 'newly_introduced');
if (!sqliFinding) {
  console.error(
    JSON.stringify(
      prScan.findings.map((f) => [
        f.ruleId,
        f.status,
        f.gateAction,
        f.filePath,
        f.startLine,
        f.attackPath.map((s) => `${s.kind}:${s.filePath}:${s.line}`).join(' > '),
      ]),
      null,
      2,
    ),
  );
  console.error('warnings:', prScan.warnings);
  throw new Error('expected an sqli finding that starts at the new reports route');
}

const sampleFindingsFinding = prScan.findings.find((f) => f.id !== sqliFinding.id && f.gateAction === 'BLOCK');

const prFindings = prScan.findings.map((finding) => {
  if (finding.id === sqliFinding.id) {
    return { ...finding, verificationStatus: 'TYPE_AND_RESCAN_VERIFIED', patchDiff: samplePatch };
  }
  if (sampleFindingsFinding && finding.id === sampleFindingsFinding.id) {
    return { ...finding, verificationStatus: 'SKIPPED', patchDiff: null };
  }
  return finding;
});

const toDecision = (finding, overrides) => ({
  schemaVersion: 1,
  id: `decision-demo-${Math.abs(
    [...finding.id].reduce((acc, ch) => acc * 31 + ch.charCodeAt(0), 7),
  )
    .toString(36)
    .slice(0, 10)}`,
  ruleCwe: finding.cwe,
  filePath: finding.filePath,
  symbolName: finding.symbolName,
  astHash: finding.astHash,
  decisionType: 'accepted_risk',
  rationale: 'Sample decision record written by hand for the demo dashboard.',
  decidedBy: 'demo-user',
  createdAt: '2026-12-10T10:00:00.000Z',
  expiresAt: null,
  status: 'active',
  ...overrides,
});

const sqlUsers = nextScan.findings.find((f) => f.ruleId === 'sqli') ?? sqliFinding;
const secretsFinding =
  prScan.findings.find((f) => f.ruleId === 'secrets') ?? prScan.findings[prScan.findings.length - 1];
const ssrfFinding = prScan.findings.find((f) => f.ruleId === 'ssrf') ?? prScan.findings[0];
const idorFinding = prScan.findings.find((f) => f.ruleId === 'idor') ?? prScan.findings[0];

const decisions = {
  items: [
    toDecision(secretsFinding, {
      id: 'decision-demo-active',
      decisionType: 'false_positive',
      rationale: 'Sample: reviewed during a demo walkthrough and accepted for this sample repository.',
      status: 'active',
    }),
    toDecision(sqlUsers, {
      id: 'decision-demo-drift',
      decisionType: 'suppress',
      rationale: 'Sample: reviewed by the security team and accepted for the demo tenant.',
      status: 'suspended_drift',
      driftReason:
        'Sample: the AST hash recorded with this decision no longer matches the current code, so the finding resurfaces.',
      expiresAt: '2026-06-01T00:00:00.000Z',
    }),
    toDecision(ssrfFinding, {
      id: 'decision-demo-expired',
      decisionType: 'accepted_risk',
      rationale: 'Sample: temporary exception that has since expired.',
      status: 'expired',
      expiresAt: '2026-11-01T00:00:00.000Z',
    }),
    toDecision(idorFinding, {
      id: 'decision-demo-revoked',
      decisionType: 'accepted_risk',
      rationale: 'Sample: revoked after the guard was removed in a refactor.',
      status: 'revoked',
    }),
  ],
};

const verifications = [
  {
    jobId: 'verify-demo-skipped',
    scanId: 'scan-demo-1',
    findingId: sampleFindingsFinding ? sampleFindingsFinding.id : sqliFinding.id,
    status: 'SKIPPED',
    attempts: 0,
    summary:
      'Sample job: no LLM provider is configured, so no patch was proposed and nothing was executed.',
    patchDiff: '',
    exploitTest: '',
    logs: [],
  },
  {
    jobId: 'verify-demo-type-and-rescan',
    scanId: 'scan-demo-1',
    findingId: sqliFinding.id,
    status: 'TYPE_AND_RESCAN_VERIFIED',
    attempts: 1,
    summary:
      'Sample job for the demo dashboard: the patched code typechecks and the finding is gone from the rescan, but the repository test suite could not run in the sandbox, so this is not a full VERIFIED result.',
    patchDiff: samplePatch,
    exploitTest:
      "it('rejects a sort column that is not allow-listed', async () => {\n  const res = await request(app).get('/api/reports?sort=id%20DESC;--');\n  expect(res.status).toBe(200);\n});\n",
    logs: [
      { step: 'prepare', ok: true, output: 'sandbox worktree ready', durationMs: 120 },
      {
        step: 'exploit-before',
        ok: true,
        output: 'exploit test failed on the vulnerable code (expected)',
        durationMs: 240,
      },
      { step: 'apply-patch', ok: true, output: 'applied 1 file', durationMs: 30 },
      { step: 'typecheck', ok: true, output: 'no type errors', durationMs: 410 },
      {
        step: 'tests',
        ok: false,
        output: 'sample: test runner unavailable in the sandbox',
        durationMs: 90,
      },
      { step: 'rescan', ok: true, output: 'finding no longer reported', durationMs: 260 },
      { step: 'cleanup', ok: true, output: 'sandbox removed', durationMs: 40 },
    ],
  },
];

/* ------------------------------------------------------------------ write */

const scans = [
  toSummary('scan-demo-1', repoId, prScan, { prNumber: 42, triggerType: 'pull_request' }),
  toSummary('scan-demo-2', repoId, safeScan, { prNumber: 43, triggerType: 'pull_request' }),
  toSummary('scan-demo-3', repoId, nextScan, { prNumber: null, triggerType: 'manual' }),
];

const scanFindings = {
  'scan-demo-1': { findings: prFindings, warnings: prScan.warnings },
  'scan-demo-2': { findings: safeScan.findings, warnings: safeScan.warnings },
  'scan-demo-3': { findings: nextScan.findings, warnings: nextScan.warnings },
};

const repos = {
  items: [
    {
      id: repoId,
      fullName: 'proofgate-samples/express-vuln',
      role: 'reviewer',
      lastScanAt: SCAN_TIMES['scan-demo-1'],
      lastGateStatus: prScan.gateStatus,
    },
  ],
  nextCursor: null,
};

fs.mkdirSync(OUT_DIR, { recursive: true });
const write = (file, value) =>
  fs.writeFileSync(path.join(OUT_DIR, file), `${JSON.stringify(value, null, 2)}\n`);

write('repos.json', repos);
write('scans.json', scans);
write('scan-findings.json', scanFindings);
write('decisions.json', decisions);
write('verifications.json', verifications);
write('finding-sample.json', sqliFinding);

console.log(
  JSON.stringify(
    {
      scans: scans.map((scan) => ({
        id: scan.id,
        gateStatus: scan.gateStatus,
        findings: scanFindings[scan.id].findings.length,
        durationMs: scan.durationMs,
      })),
      sampleFinding: { id: sqliFinding.id, steps: sqliFinding.attackPath.map((s) => s.kind) },
    },
    null,
    2,
  ),
);
