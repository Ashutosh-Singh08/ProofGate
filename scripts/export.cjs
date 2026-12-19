#!/usr/bin/env node
/*
 * Copy the ProofGate project into a folder of your choice.
 *
 * This session may only write inside its own worktree, so the copy has to be
 * started by you:
 *
 *   node scripts/export.cjs C:\Users\Ashutosh\Desktop\projects2026_2027\proofgate
 *
 * node_modules, dist and .git are skipped (they are machine specific or are a
 * worktree pointer that would break outside the original repo). A fresh git
 * repository is created in the target unless --no-git is passed.
 */

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const argv = process.argv.slice(2);
const withGit = !argv.includes('--no-git');
const targetArg = argv.find((arg) => !arg.startsWith('--'));

if (!targetArg) {
  console.error('usage: node scripts/export.cjs <target-directory> [--no-git]');
  process.exit(1);
}

const source = path.resolve(__dirname, '..');
const target = path.resolve(targetArg);

if (target === source || target.startsWith(`${source}${path.sep}`)) {
  console.error('target must be outside the project folder');
  process.exit(1);
}

if (fs.existsSync(target) && fs.readdirSync(target).length > 0) {
  console.error(`target already exists and is not empty: ${target}`);
  process.exit(1);
}

const SKIP_DIRS = new Set([
  'node_modules',
  'dist',
  '.git',
  'coverage',
  '.next',
  '.turbo',
  '.cache',
  '.proofgate',
]);
const SKIP_FILES = new Set(['.DS_Store', '.git']);

function shouldSkipFile(name) {
  // `.git` must be skipped even when it is a *file*: inside a linked git
  // worktree `.git` is a pointer to the original repository, and copying it
  // would make the exported folder silently operate on the source repo.
  return SKIP_FILES.has(name) || name.endsWith('.tsbuildinfo');
}

let copiedFiles = 0;
let copiedBytes = 0;

function copyDirectory(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      copyDirectory(path.join(from, entry.name), path.join(to, entry.name));
      continue;
    }
    if (!entry.isFile() || shouldSkipFile(entry.name)) continue;

    const fromFile = path.join(from, entry.name);
    const toFile = path.join(to, entry.name);
    fs.copyFileSync(fromFile, toFile);
    copiedFiles += 1;
    copiedBytes += fs.statSync(fromFile).size;
  }
}

console.log(`copying ${source}`);
console.log(`      -> ${target}`);
copyDirectory(source, target);
console.log(`copied ${copiedFiles} files (${(copiedBytes / 1024).toFixed(0)} KB)`);

if (withGit) {
  try {
    execFileSync('git', ['init', '-q'], { cwd: target, stdio: 'inherit' });
    execFileSync('git', ['add', '-A'], { cwd: target, stdio: 'inherit' });
    execFileSync('git', ['commit', '-q', '-m', 'Import ProofGate project'], { cwd: target, stdio: 'inherit' });
    console.log('created a fresh git repository with one commit');
  } catch (error) {
    console.warn(`git step skipped: ${error.message.split('\n')[0]}`);
  }
}

console.log('\nnext steps:');
console.log(`  cd "${target}"`);
console.log('  pnpm install');
console.log('  pnpm build && pnpm test');
