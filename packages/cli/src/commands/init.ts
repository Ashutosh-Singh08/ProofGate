import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_CONFIG } from '@proofgate/types';
import { proofgateDir, readJsonFile, writeFileEnsureDir, type CliDeps } from '../io';

interface PackageJson {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

const FRAMEWORK_HINTS: Array<{ dep: string; label: string }> = [
  { dep: 'express', label: 'express' },
  { dep: 'next', label: 'next.js' },
  { dep: 'fastify', label: 'fastify' },
  { dep: 'koa', label: 'koa' },
];

const DATA_HINTS: Array<{ dep: string; label: string }> = [
  { dep: 'pg', label: 'pg (SQL)' },
  { dep: 'mysql2', label: 'mysql2 (SQL)' },
  { dep: 'mysql', label: 'mysql (SQL)' },
  { dep: 'sequelize', label: 'sequelize (SQL)' },
  { dep: 'prisma', label: 'prisma (SQL)' },
  { dep: '@prisma/client', label: 'prisma (SQL)' },
  { dep: 'mongoose', label: 'mongoose (NoSQL)' },
  { dep: 'mongodb', label: 'mongodb (NoSQL)' },
];

const GITIGNORE_BLOCK = [
  '',
  '# ProofGate runtime artefacts',
  '.proofgate/cache.json',
  '.proofgate/cache.json.*.tmp',
  '.proofgate/worktrees/',
  '.proofgate/verify/',
  '.proofgate/tmp/',
  '.proofgate/decisions.json.*.tmp',
  '',
].join('\n');

export interface InitResult {
  exitCode: number;
  created: string[];
  skipped: string[];
  detected: string[];
}

/** Deterministic profile of the repository (no AI; the PRD's profiler is milestone 5). */
export function profileRepo(rootDir: string): string[] {
  const pkg = readJsonFile<PackageJson>(path.join(rootDir, 'package.json'));
  const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
  const detected: string[] = [];

  for (const hint of FRAMEWORK_HINTS) if (deps[hint.dep]) detected.push(hint.label);
  for (const hint of DATA_HINTS) if (deps[hint.dep] && !detected.includes(hint.label)) detected.push(hint.label);
  return detected;
}

export function runInit(deps: CliDeps, options: { force?: boolean } = {}): InitResult {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd);
  const dir = proofgateDir(rootDir);

  const configPath = path.join(dir, 'config.json');
  const decisionsPath = path.join(dir, 'decisions.json');
  const created: string[] = [];
  const skipped: string[] = [];

  if (fs.existsSync(configPath) && !options.force) {
    skipped.push('.proofgate/config.json');
  } else {
    writeFileEnsureDir(configPath, `${JSON.stringify(DEFAULT_CONFIG, null, 2)}\n`);
    created.push('.proofgate/config.json');
  }

  if (fs.existsSync(decisionsPath) && !options.force) {
    skipped.push('.proofgate/decisions.json');
  } else {
    writeFileEnsureDir(decisionsPath, `${JSON.stringify({ schemaVersion: 1, decisions: [] }, null, 2)}\n`);
    created.push('.proofgate/decisions.json');
  }

  const gitignorePath = path.join(rootDir, '.gitignore');
  const existing = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
  if (existing.includes('.proofgate/cache.json')) {
    skipped.push('.gitignore (already lists ProofGate artefacts)');
  } else {
    const prefix = existing.length === 0 || existing.endsWith('\n') ? '' : '\n';
    writeFileEnsureDir(gitignorePath, `${existing}${prefix}${GITIGNORE_BLOCK}`);
    created.push('.gitignore entries');
  }

  const detected = profileRepo(rootDir);

  io.out(`ProofGate initialised in ${rootDir}`);
  for (const item of created) io.out(`  created  ${item}`);
  for (const item of skipped) io.out(`  kept     ${item}`);
  if (detected.length > 0) io.out(`  detected ${detected.join(', ')}`);
  else io.out('  detected no framework/database dependency in package.json');
  io.out('');
  io.out('Next: `proofgate scan --staged` (or `--full`), then `proofgate hook install`.');

  return { exitCode: 0, created, skipped, detected };
}
