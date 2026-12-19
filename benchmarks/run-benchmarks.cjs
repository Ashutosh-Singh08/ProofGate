#!/usr/bin/env node
/*
 * ProofGate benchmark runner (milestone 10).
 *
 * Measures the deterministic engine on:
 *   - the two local fixtures (benchmarks/fixtures/*), and
 *   - pinned clones of real vulnerable repositories (benchmarks/corpus.lock.json).
 *
 * Every repository is scanned with `analyze({ mode: 'full', cacheDir: null, decisionsPath: null })`
 * in a SEPARATE Node process, N times (default 5), alternating:
 *   cold — fresh process, first scan measured (module load + cold file cache included in processMs)
 *   warm — fresh process, one unmeasured warm-up scan, then the measured scan
 *
 * Honesty rules implemented here:
 *   - a repository that cannot be cloned / pinned / scanned is reported as NOT RUN with the reason;
 *     it is never skipped silently and never substituted with invented numbers;
 *   - recall is computed against benchmarks/ground-truth.json (hand-curated, incomplete) and is
 *     explicitly a lower-bound-style coverage sanity metric, NOT precision;
 *   - findings of all repetitions are compared; a difference between repetitions is reported.
 *
 * Usage:
 *   node benchmarks/run-benchmarks.cjs [--reps 5] [--only id,id] [--out benchmarks/out] [--skip-clone]
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const CORE_DIST = path.join(ROOT, 'packages', 'core', 'dist', 'index.js');
const LOCK_PATH = path.join(__dirname, 'corpus.lock.json');
const GROUND_TRUTH_PATH = path.join(__dirname, 'ground-truth.json');

/**
 * CWEs that the shipped rules can actually emit on a finding.
 * Source: packages/core/src/analysis/rules/*.ts (rule `cwe` fields plus the
 * sub-CWEs of the `config` rule). CWE-16 is the declared id of the config rule
 * but no finding ever carries it (config findings use the specific CWE), so it
 * is intentionally NOT listed as covered.
 */
const PROOFGATE_COVERED_CWES = new Map([
  ['CWE-89', 'sqli'],
  ['CWE-943', 'nosqli'],
  ['CWE-306', 'auth'],
  ['CWE-78', 'cmd-exec'],
  ['CWE-918', 'ssrf'],
  ['CWE-22', 'path-traversal'],
  ['CWE-601', 'redirect'],
  ['CWE-639', 'idor'],
  ['CWE-798', 'secrets'],
  ['CWE-942', 'config'],
  ['CWE-295', 'config'],
  ['CWE-614', 'config'],
  ['CWE-250', 'config'],
  ['CWE-1188', 'config'],
]);

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

// ---------------------------------------------------------------------------
// worker mode
// ---------------------------------------------------------------------------

function workerMain(rootDir, kind) {
  const startedLoad = process.hrtime.bigint();
  const core = require(CORE_DIST);
  const requireMs = Number(process.hrtime.bigint() - startedLoad) / 1e6;

  const scan = () =>
    core.analyze({
      rootDir,
      mode: 'full',
      cacheDir: null,
      decisionsPath: null,
    });

  let warmupMs = null;
  if (kind === 'warm') {
    const before = Date.now();
    scan();
    warmupMs = Date.now() - before;
  }

  const wallStart = Date.now();
  const result = scan();
  const wallMs = Date.now() - wallStart;

  process.stdout.write(
    `${JSON.stringify({
      ok: true,
      kind,
      requireMs,
      warmupMs,
      wallMs,
      durationMs: result.durationMs,
      analyzerVersion: core.ANALYZER_VERSION ?? null,
      coreVersion: core.CORE_VERSION ?? null,
      gateStatus: result.gateStatus,
      gateReason: result.gateReason,
      filesTotal: result.filesTotal,
      filesRead: result.filesRead,
      routesScanned: result.routesScanned,
      counts: result.counts,
      warnings: result.warnings,
      findings: result.findings,
    })}\n`,
  );
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const options = { reps: 5, only: null, out: path.join(__dirname, 'out'), skipClone: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--reps') options.reps = Number(argv[++i]);
    else if (arg === '--only') options.only = new Set(argv[++i].split(',').map((s) => s.trim()).filter(Boolean));
    else if (arg === '--out') options.out = path.resolve(argv[++i]);
    else if (arg === '--skip-clone') options.skipClone = true;
    else if (arg === '--help' || arg === '-h') {
      console.log('usage: node benchmarks/run-benchmarks.cjs [--reps N] [--only id,id] [--out dir] [--skip-clone]');
      process.exit(0);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!Number.isInteger(options.reps) || options.reps < 1) throw new Error('--reps must be a positive integer');
  return options;
}

function git(args, cwd) {
  const result = spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  return {
    ok: result.status === 0,
    code: result.status,
    stdout: (result.stdout ?? '').trim(),
    stderr: (result.stderr ?? '').trim(),
    error: result.error ? String(result.error.message ?? result.error) : null,
  };
}

function firstLine(text) {
  if (!text) return '';
  return text.split(/\r?\n/).find((line) => line.trim().length > 0) ?? '';
}

function sorted(values) {
  return [...values].sort((a, b) => a - b);
}

/** Nearest-rank percentile: p95 of 5 samples is the 5th smallest value. */
function percentile(values, p) {
  if (values.length === 0) return null;
  const up = sorted(values);
  const index = Math.min(up.length - 1, Math.max(0, Math.ceil(p * up.length) - 1));
  return up[index];
}

function median(values) {
  if (values.length === 0) return null;
  const up = sorted(values);
  const mid = Math.floor(up.length / 2);
  return up.length % 2 === 1 ? up[mid] : (up[mid - 1] + up[mid]) / 2;
}

function digest(value) {
  return crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 16);
}

function countBy(items, key) {
  const counts = {};
  for (const item of items) {
    const value = key(item);
    counts[value] = (counts[value] ?? 0) + 1;
  }
  return counts;
}

function toolVersion(command, args) {
  try {
    const result = spawnSync(command, args, { encoding: 'utf8', shell: process.platform === 'win32' });
    if (result.status !== 0) return { version: null, error: firstLine(result.stderr ?? '') || `exit ${result.status}` };
    return { version: firstLine(result.stdout ?? ''), error: null };
  } catch (error) {
    return { version: null, error: String(error && error.message ? error.message : error) };
  }
}

// ---------------------------------------------------------------------------
// corpus preparation
// ---------------------------------------------------------------------------

function prepareFixture(entry) {
  const dir = path.join(ROOT, entry.path);
  if (!fs.existsSync(dir)) {
    return { id: entry.id, kind: 'fixture', dir, runnable: false, reason: `fixture path does not exist: ${entry.path}` };
  }
  return { id: entry.id, kind: 'fixture', dir, runnable: true, path: entry.path };
}

function prepareRepo(entry, corpusDir, options) {
  const dir = path.join(corpusDir, entry.id);
  const base = { id: entry.id, kind: 'corpus', dir, remote: entry.remote, note: entry.note ?? null, substituteFor: entry.substituteFor ?? null };

  if (options.skipClone && !fs.existsSync(dir)) {
    return { ...base, runnable: false, cloneAction: 'skipped', reason: '--skip-clone was passed and the clone is missing' };
  }

  let commit = entry.commit;
  let resolvedFromRemote = null;

  if (commit === null || commit === undefined) {
    // No pinned SHA: resolve the default branch head, and record what happened.
    const probe = git(['ls-remote', entry.remote, 'HEAD']);
    if (!probe.ok) {
      const detail = firstLine(probe.stderr) || probe.error || `git exited with ${probe.code}`;
      return {
        ...base,
        runnable: false,
        cloneAction: 'failed',
        reason: `no pinned commit in corpus.lock.json and \`git ls-remote ${entry.remote} HEAD\` failed: ${detail}`,
      };
    }
    commit = (probe.stdout.split(/\s+/)[0] ?? '').trim() || null;
    resolvedFromRemote = commit;
    if (!commit) {
      return { ...base, runnable: false, cloneAction: 'failed', reason: 'git ls-remote returned no HEAD sha' };
    }
  }

  if (!fs.existsSync(path.join(dir, '.git'))) {
    fs.rmSync(dir, { recursive: true, force: true });
    const clone = git(['clone', '--quiet', entry.remote, dir]);
    if (!clone.ok) {
      const detail = firstLine(clone.stderr) || clone.error || `git exited with ${clone.code}`;
      return { ...base, runnable: false, cloneAction: 'failed', reason: `git clone failed: ${detail}` };
    }
    const checkout = git(['checkout', '--detach', '--quiet', commit], dir);
    if (!checkout.ok) {
      const detail = firstLine(checkout.stderr) || checkout.error || `git exited with ${checkout.code}`;
      return { ...base, runnable: false, cloneAction: 'failed', reason: `git checkout ${commit} failed: ${detail}` };
    }
    return { ...base, runnable: true, cloneAction: 'cloned', commit, pinnedCommit: entry.commit ?? null, resolvedFromRemote };
  }

  const head = git(['rev-parse', 'HEAD'], dir);
  const actualRemote = git(['remote', 'get-url', 'origin'], dir);
  if (!head.ok) {
    return { ...base, runnable: false, cloneAction: 'failed', reason: `existing clone is unusable: ${firstLine(head.stderr) || head.error}` };
  }

  if (head.stdout !== commit) {
    const fetch = git(['fetch', '--quiet', 'origin', commit], dir);
    if (!fetch.ok) {
      return {
        ...base,
        runnable: false,
        cloneAction: 'failed',
        currentHead: head.stdout,
        reason: `clone is at ${head.stdout}, pinned commit ${commit} could not be fetched: ${firstLine(fetch.stderr) || fetch.error}`,
      };
    }
    const checkout = git(['checkout', '--detach', '--quiet', commit], dir);
    if (!checkout.ok) {
      const detail = firstLine(checkout.stderr) || checkout.error || `git exited with ${checkout.code}`;
      return { ...base, runnable: false, cloneAction: 'failed', currentHead: head.stdout, reason: `git checkout ${commit} failed: ${detail}` };
    }
    return {
      ...base,
      runnable: true,
      cloneAction: 'checked-out',
      commit,
      pinnedCommit: entry.commit ?? null,
      resolvedFromRemote,
      actualRemote: actualRemote.ok ? actualRemote.stdout : null,
    };
  }

  return {
    ...base,
    runnable: true,
    cloneAction: 'reused',
    commit,
    pinnedCommit: entry.commit ?? null,
    resolvedFromRemote,
    actualRemote: actualRemote.ok ? actualRemote.stdout : null,
  };
}

// ---------------------------------------------------------------------------
// one repetition (separate process)
// ---------------------------------------------------------------------------

function runRepetition(dir, kind, timeoutMs) {
  const result = spawnSync(process.execPath, [__filename, '--worker', dir, kind], {
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
    timeout: timeoutMs,
  });

  if (result.error) {
    return { ok: false, kind, error: `child process failed: ${result.error.message}` };
  }
  if (result.status !== 0) {
    return {
      ok: false,
      kind,
      error: `child exited with ${result.status}: ${firstLine(result.stderr ?? '') || firstLine(result.stdout ?? '')}`,
    };
  }

  const lines = (result.stdout ?? '').split(/\r?\n/).filter((line) => line.trim().startsWith('{'));
  const last = lines[lines.length - 1];
  if (!last) return { ok: false, kind, error: 'child produced no JSON payload' };

  try {
    const payload = JSON.parse(last);
    if (payload.ok !== true) return { ok: false, kind, error: payload.error ?? 'worker reported failure' };
    return { ok: true, kind, ...payload };
  } catch (error) {
    return { ok: false, kind, error: `could not parse worker output: ${error.message}` };
  }
}

// ---------------------------------------------------------------------------
// recall
// ---------------------------------------------------------------------------

function normalisePath(value) {
  return String(value).replace(/\\/g, '/');
}

function computeRecall(findings, expected) {
  const produced = new Set(findings.map((finding) => `${finding.cwe}|${normalisePath(finding.filePath)}`));
  const entries = expected.map((entry) => {
    const key = `${entry.cwe}|${normalisePath(entry.file)}`;
    const matched = produced.has(key);
    const rule = PROOFGATE_COVERED_CWES.get(entry.cwe) ?? null;
    const matchingFindings = matched
      ? findings.filter((finding) => finding.cwe === entry.cwe && normalisePath(finding.filePath) === normalisePath(entry.file)).map((finding) => finding.id)
      : [];
    return {
      ...entry,
      matched,
      coveredByRule: rule,
      matchingFindingIds: matchingFindings,
      missReason: matched ? null : rule ? `a rule exists for ${entry.cwe} (${rule}) but it produced no finding in this file` : `no ProofGate rule emits ${entry.cwe}`,
    };
  });

  const covered = entries.filter((entry) => entry.coveredByRule !== null);
  return {
    expectedAll: entries.length,
    matchedAll: entries.filter((entry) => entry.matched).length,
    expectedCovered: covered.length,
    matchedCovered: covered.filter((entry) => entry.matched).length,
    entries,
  };
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

function main() {
  const options = parseArgs(process.argv.slice(2));
  const lock = JSON.parse(fs.readFileSync(LOCK_PATH, 'utf8'));
  const groundTruth = JSON.parse(fs.readFileSync(GROUND_TRUTH_PATH, 'utf8'));
  const corpusDir = path.join(ROOT, lock.corpusDir ?? 'benchmarks/corpus');

  const coreAvailable = fs.existsSync(CORE_DIST);

  const targets = [];
  for (const entry of lock.fixtures ?? []) {
    if (options.only && !options.only.has(entry.id)) continue;
    targets.push(prepareFixture(entry));
  }
  for (const entry of lock.repos ?? []) {
    if (options.only && !options.only.has(entry.id)) continue;
    if (!coreAvailable) continue;
    targets.push(prepareRepo(entry, corpusDir, options));
  }

  const results = [];
  const notRun = [];

  for (const target of targets) {
    if (!coreAvailable) {
      notRun.push({ id: target.id, remote: target.remote ?? null, reason: `engine not built: ${path.relative(ROOT, CORE_DIST)} is missing (run \`pnpm build\`)` });
      continue;
    }
    if (!target.runnable) {
      notRun.push({ id: target.id, remote: target.remote ?? null, reason: target.reason });
      continue;
    }

    const repetitions = [];
    const failures = [];
    for (let i = 0; i < options.reps; i += 1) {
      const kind = i % 2 === 0 ? 'cold' : 'warm';
      const rep = runRepetition(target.dir, kind, 15 * 60 * 1000);
      if (rep.ok) repetitions.push(rep);
      else failures.push({ kind, index: i, error: rep.error });
    }

    if (repetitions.length === 0) {
      notRun.push({
        id: target.id,
        remote: target.remote ?? null,
        reason: `every repetition failed: ${failures.map((failure) => failure.error).join(' | ')}`,
      });
      continue;
    }

    const findingDigests = [...new Set(repetitions.map((rep) => digest(rep.findings)))];
    const reference = repetitions[repetitions.length - 1];
    const durations = repetitions.map((rep) => rep.durationMs);
    const walls = repetitions.map((rep) => rep.wallMs);

    const expected =
      target.kind === 'fixture'
        ? ((groundTruth.fixtures ?? {})[target.id]?.expected ?? [])
        : ((groundTruth.repos ?? {})[target.id]?.expected ?? []);

    const provenance =
      target.kind === 'fixture'
        ? ((groundTruth.fixtures ?? {})[target.id]?.provenance ?? null)
        : ((groundTruth.repos ?? {})[target.id]?.provenance ?? null);

    results.push({
      id: target.id,
      kind: target.kind,
      path: target.kind === 'fixture' ? target.path : path.relative(ROOT, target.dir).split(path.sep).join('/'),
      remote: target.remote ?? null,
      actualRemote: target.actualRemote ?? null,
      commit: target.commit ?? null,
      pinnedCommit: target.pinnedCommit ?? null,
      resolvedFromRemote: target.resolvedFromRemote ?? null,
      cloneAction: target.cloneAction ?? null,
      note: target.note ?? null,
      substituteFor: target.substituteFor ?? null,
      repetitionsRequested: options.reps,
      repetitionsCompleted: repetitions.length,
      failedRepetitions: failures,
      findingsIdenticalAcrossRepetitions: findingDigests.length === 1,
      findingsDigest: findingDigests.length === 1 ? findingDigests[0] : findingDigests,
      analyzerVersion: reference.analyzerVersion,
      gateStatus: reference.gateStatus,
      gateReason: reference.gateReason,
      filesTotal: reference.filesTotal,
      filesRead: reference.filesRead,
      routesScanned: reference.routesScanned,
      counts: reference.counts,
      warnings: reference.warnings,
      scanDurationMs: {
        median: median(durations),
        p95: percentile(durations, 0.95),
        min: Math.min(...durations),
        max: Math.max(...durations),
        samples: durations,
      },
      wallClockMs: {
        median: median(walls),
        p95: percentile(walls, 0.95),
        samples: walls,
      },
      coldMedianMs: median(repetitions.filter((rep) => rep.kind === 'cold').map((rep) => rep.durationMs)),
      warmMedianMs: median(repetitions.filter((rep) => rep.kind === 'warm').map((rep) => rep.durationMs)),
      processLoadMs: median(repetitions.map((rep) => rep.requireMs)),
      findingsTotal: reference.findings.length,
      findingsByRule: countBy(reference.findings, (finding) => finding.ruleId),
      findingsByCwe: countBy(reference.findings, (finding) => finding.cwe),
      findingsBySeverity: Object.fromEntries(SEVERITIES.map((severity) => [severity, reference.findings.filter((finding) => finding.severity === severity).length])),
      findingsByGateAction: countBy(reference.findings, (finding) => finding.gateAction),
      findings: reference.findings.map((finding) => ({
        id: finding.id,
        ruleId: finding.ruleId,
        cwe: finding.cwe,
        severity: finding.severity,
        gateAction: finding.gateAction,
        status: finding.status,
        filePath: finding.filePath,
        startLine: finding.startLine,
        symbolName: finding.symbolName,
        title: finding.title,
      })),
      recall: expected.length > 0 ? computeRecall(reference.findings, expected) : null,
      groundTruthProvenance: expected.length > 0 ? provenance : null,
    });

    const row = results[results.length - 1];
    console.log(
      `${row.id.padEnd(12)} ${String(row.findingsTotal).padStart(3)} findings  median ${String(row.scanDurationMs.median).padStart(6)}ms  p95 ${String(row.scanDurationMs.p95).padStart(6)}ms  gate ${row.gateStatus}  files ${row.filesRead}/${row.filesTotal}  routes ${row.routesScanned}`,
    );
  }

  const report = buildReport({ options, results, notRun, lock, groundTruth, coreAvailable });
  fs.mkdirSync(options.out, { recursive: true });
  fs.writeFileSync(path.join(options.out, 'report.json'), `${JSON.stringify(report, null, 2)}\n`);
  fs.writeFileSync(path.join(options.out, 'report.md'), renderMarkdown(report));

  console.log('');
  console.log(`wrote ${path.relative(ROOT, path.join(options.out, 'report.json'))}`);
  console.log(`wrote ${path.relative(ROOT, path.join(options.out, 'report.md'))}`);
  if (notRun.length > 0) {
    console.log('');
    console.log('NOT RUN:');
    for (const entry of notRun) console.log(`  - ${entry.id}: ${entry.reason}`);
  }
}

function buildReport({ options, results, notRun, lock }) {
  const cpus = os.cpus();
  return {
    schema: 'proofgate.benchmark-report/1',
    generatedAt: new Date().toISOString(),
    command: `node benchmarks/run-benchmarks.cjs${process.argv.slice(2).map((arg) => ` ${arg}`).join('')}`,
    repetitionsPerRepo: options.reps,
    repetitionPolicy: 'alternating cold (fresh process, first scan) and warm (fresh process, one unmeasured warm-up scan, then measured scan)',
    percentileMethod: 'nearest-rank: p95 of 5 samples is the 5th smallest value; median of an even count is the mean of the two middle values',
    analyzeOptions: { mode: 'full', cacheDir: null, decisionsPath: null },
    environment: {
      node: process.version,
      v8: process.versions.v8,
      typescript: process.versions.typescript ?? null,
      platform: process.platform,
      osType: os.type(),
      osRelease: os.release(),
      arch: process.arch,
      cpuCount: cpus.length,
      cpuModel: cpus.length > 0 ? cpus[0].model : null,
      totalMemoryGb: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
      git: toolVersion('git', ['--version']),
      pnpm: toolVersion('pnpm', ['--version']),
    },
    corpusLock: {
      path: 'benchmarks/corpus.lock.json',
      fetchedAt: lock.fetchedAt ?? null,
      repos: (lock.repos ?? []).map((entry) => ({ id: entry.id, remote: entry.remote, commit: entry.commit })),
    },
    groundTruth: {
      path: 'benchmarks/ground-truth.json',
      caveat:
        'Hand-curated and incomplete: it lists only publicly documented / self-declared vulnerability classes with a file. Recall computed from it is a lower-bound-style coverage sanity metric. Precision (false positives) was NOT measured and must not be inferred from these numbers.',
    },
    repositories: results,
    notRun,
  };
}

function pct(matched, expected) {
  if (!expected) return 'n/a';
  return `${((matched / expected) * 100).toFixed(1)}%`;
}

function renderMarkdown(report) {
  const lines = [];
  lines.push('# ProofGate benchmark report');
  lines.push('');
  lines.push(`- Generated: ${report.generatedAt}`);
  lines.push(`- Command: \`${report.command}\``);
  lines.push(`- Repetitions per repository: ${report.repetitionsPerRepo} (${report.repetitionPolicy})`);
  lines.push(`- ` + '`analyze({ mode: \'full\', cacheDir: null, decisionsPath: null })`');
  lines.push(`- Percentile method: ${report.percentileMethod}`);
  lines.push('');
  lines.push('## Environment');
  lines.push('');
  lines.push('| key | value |');
  lines.push('| --- | --- |');
  const env = report.environment;
  lines.push(`| node | ${env.node} (V8 ${env.v8}) |`);
  lines.push(`| OS | ${env.osType} ${env.osRelease} (${env.platform}/${env.arch}) |`);
  lines.push(`| CPU | ${env.cpuCount} x ${env.cpuModel ?? 'unknown'} |`);
  lines.push(`| RAM | ${env.totalMemoryGb} GB |`);
  lines.push(`| git | ${env.git.version ?? `unavailable (${env.git.error})`} |`);
  lines.push(`| pnpm | ${env.pnpm.version ?? `unavailable (${env.pnpm.error})`} |`);
  lines.push('');

  lines.push('## Repositories that were run');
  lines.push('');
  lines.push('| repo | source | commit | files read/total | routes scanned | findings | BLOCK/WARN/PASS | gate | median ms | p95 ms | cold median | warm median | rep digests identical |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  for (const repo of report.repositories) {
    const source = repo.kind === 'fixture' ? `fixture \`${repo.path}\`` : `${repo.remote}`;
    lines.push(
      `| ${repo.id} | ${source} | ${repo.commit ? `\`${repo.commit.slice(0, 12)}\`` : 'n/a'} | ${repo.filesRead}/${repo.filesTotal} | ${repo.routesScanned} | ${repo.findingsTotal} | ${repo.counts.block}/${repo.counts.warn}/${repo.counts.pass} | ${repo.gateStatus} | ${repo.scanDurationMs.median} | ${repo.scanDurationMs.p95} | ${repo.coldMedianMs ?? 'n/a'} | ${repo.warmMedianMs ?? 'n/a'} | ${repo.findingsIdenticalAcrossRepetitions ? 'yes' : `NO (${repo.findingsDigest.join(', ')})`} |`,
    );
  }
  lines.push('');

  lines.push('## Repositories that were NOT run');
  lines.push('');
  if (report.notRun.length === 0) {
    lines.push('None.');
  } else {
    lines.push('| repo | remote | reason |');
    lines.push('| --- | --- | --- |');
    for (const entry of report.notRun) {
      lines.push(`| ${entry.id} | ${entry.remote ?? 'n/a'} | ${entry.reason.replace(/\|/g, '/')} |`);
    }
  }
  lines.push('');

  lines.push('## Findings by rule and severity');
  lines.push('');
  for (const repo of report.repositories) {
    lines.push(`### ${repo.id}`);
    lines.push('');
    lines.push(`- files read/total: ${repo.filesRead}/${repo.filesTotal}; routes scanned: ${repo.routesScanned}; gate: ${repo.gateStatus} (${repo.gateReason})`);
    lines.push(`- commits in corpus: ${repo.commit ?? 'n/a'} (clone action: ${repo.cloneAction ?? 'n/a'}; remote reported by git: ${repo.actualRemote ?? 'n/a'})`);
    if (repo.note) lines.push(`- note: ${repo.note}`);
    if (repo.failedRepetitions.length > 0) {
      lines.push(`- **failed repetitions (${repo.failedRepetitions.length})**: ${repo.failedRepetitions.map((failure) => `[${failure.kind}] ${failure.error}`).join(' | ')}`);
    }
    if (repo.warnings.length > 0) lines.push(`- scanner warnings: ${repo.warnings.map((warning) => `\`${warning}\``).join(', ')}`);
    lines.push('');
    if (repo.findingsTotal === 0) {
      lines.push('No findings.');
      lines.push('');
      continue;
    }
    lines.push('| rule | CWE | count |');
    lines.push('| --- | --- | --- |');
    const rules = Object.keys(repo.findingsByRule).sort();
    const cweByRule = {};
    for (const finding of repo.findings) cweByRule[finding.ruleId] = finding.cwe;
    for (const rule of rules) {
      lines.push(`| ${rule} | ${cweByRule[rule] ?? ''} | ${repo.findingsByRule[rule]} |`);
    }
    lines.push('');
    lines.push('| severity | count |');
    lines.push('| --- | --- |');
    for (const severity of SEVERITIES) {
      if (repo.findingsBySeverity[severity] > 0) lines.push(`| ${severity} | ${repo.findingsBySeverity[severity]} |`);
    }
    lines.push('');
    lines.push('<details><summary>findings</summary>');
    lines.push('');
    lines.push('| gate | severity | CWE | file:line | symbol | title |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const finding of repo.findings) {
      lines.push(`| ${finding.gateAction} | ${finding.severity} | ${finding.cwe} | ${finding.filePath}:${finding.startLine} | ${finding.symbolName} | ${finding.title.replace(/\|/g, '/')} |`);
    }
    lines.push('');
    lines.push('</details>');
    lines.push('');
  }

  lines.push('## Recall against the curated ground truth');
  lines.push('');
  lines.push('> ' + report.groundTruth.caveat);
  lines.push('');
  lines.push('| repo | provenance | matched / expected (all classes) | % | matched / expected (classes a ProofGate rule can emit) | % |');
  lines.push('| --- | --- | --- | --- | --- | --- |');
  for (const repo of report.repositories) {
    if (!repo.recall) continue;
    lines.push(
      `| ${repo.id} | ${repo.groundTruthProvenance} | ${repo.recall.matchedAll} / ${repo.recall.expectedAll} | ${pct(repo.recall.matchedAll, repo.recall.expectedAll)} | ${repo.recall.matchedCovered} / ${repo.recall.expectedCovered} | ${pct(repo.recall.matchedCovered, repo.recall.expectedCovered)} |`,
    );
  }
  lines.push('');
  for (const repo of report.repositories) {
    if (!repo.recall) continue;
    lines.push(`### ${repo.id} — missed ground-truth entries`);
    lines.push('');
    const missed = repo.recall.entries.filter((entry) => !entry.matched);
    if (missed.length === 0) {
      lines.push('None.');
    } else {
      lines.push('| CWE | file | class | why no match |');
      lines.push('| --- | --- | --- | --- |');
      for (const entry of missed) {
        lines.push(`| ${entry.cwe} | ${entry.file} | ${entry.class.replace(/\|/g, '/')} | ${entry.missReason} |`);
      }
    }
    lines.push('');
  }

  lines.push('## Reproducing');
  lines.push('');
  lines.push('```bash');
  lines.push('pnpm build                      # the runner requires packages/core/dist/index.js');
  lines.push(`${report.command}`);
  lines.push('```');
  lines.push('');
  lines.push('Pinned commits and remotes are recorded in `benchmarks/corpus.lock.json`; the curated expectations are in `benchmarks/ground-truth.json`.');
  lines.push('');
  return `${lines.join('\n')}\n`;
}

if (process.argv[2] === '--worker') {
  const kind = process.argv[4] === 'warm' ? 'warm' : 'cold';
  try {
    workerMain(path.resolve(process.argv[3]), kind);
  } catch (error) {
    process.stdout.write(`${JSON.stringify({ ok: false, error: String(error && error.stack ? error.stack : error) })}\n`);
    process.exitCode = 1;
  }
} else {
  try {
    main();
  } catch (error) {
    console.error(`run-benchmarks failed: ${error && error.stack ? error.stack : error}`);
    process.exitCode = 2;
  }
}
