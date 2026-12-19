import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { WORKTREE_TTL_MS, WorktreeSandbox } from '../src/sandbox/worktree-sandbox';
import { commitAll, DB_MODULE, EXPRESS_PACKAGE, git, makeRepo, removeRepo, VULNERABLE_APP, writeFiles } from './helpers';

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

function repo(files: Record<string, string>): string {
  const dir = makeRepo({ ...files });
  dirs.push(dir);
  return dir;
}

const FILES = {
  ...EXPRESS_PACKAGE,
  'src/app.js': VULNERABLE_APP,
  'src/db.js': DB_MODULE,
};

describe('WorktreeSandbox', () => {
  it('reports availability only inside a git work tree', async () => {
    const root = repo(FILES);
    expect((await new WorktreeSandbox({ rootDir: root }).available()).ok).toBe(true);

    const plain = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'proofgate-plain-'));
    dirs.push(plain);
    const unavailable = await new WorktreeSandbox({ rootDir: plain }).available();
    expect(unavailable.ok).toBe(false);
    expect(unavailable.reason).toContain('not a git work tree');
  });

  it('creates a detached worktree at HEAD and removes it again', async () => {
    const root = repo(FILES);
    const sandbox = new WorktreeSandbox({ rootDir: root });

    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    expect(fs.existsSync(path.join(handle.rootDir, 'src', 'app.js'))).toBe(true);
    expect(fs.existsSync(path.join(handle.rootDir, 'node_modules', 'express', 'index.js'))).toBe(true);
    expect(sandbox.activeSandboxes).toContain(handle.rootDir);

    const head = git(handle.rootDir, ['rev-parse', 'HEAD']).trim();
    expect(head).toBe(git(root, ['rev-parse', 'HEAD']).trim());

    await sandbox.destroy(handle);
    expect(fs.existsSync(handle.rootDir)).toBe(false);
    expect(git(root, ['worktree', 'list']).split('\n').filter(Boolean)).toHaveLength(1);
  });

  it('applies the staged diff inside the sandbox only', async () => {
    const root = repo(FILES);
    writeFiles(root, { 'src/app.js': `${VULNERABLE_APP}\n// staged change\n` });
    git(root, ['add', 'src/app.js']);

    const sandbox = new WorktreeSandbox({ rootDir: root });
    const withDiff = await sandbox.prepare({ rootDir: root, applyStagedDiff: true, linkNodeModules: false });
    expect(fs.readFileSync(path.join(withDiff.rootDir, 'src', 'app.js'), 'utf8')).toContain('// staged change');

    const withoutDiff = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    expect(fs.readFileSync(path.join(withoutDiff.rootDir, 'src', 'app.js'), 'utf8')).not.toContain('// staged change');

    await sandbox.destroy(withDiff);
    await sandbox.destroy(withoutDiff);
  });

  it('links node_modules read-only when asked', async () => {
    // node_modules exists on the host but is not committed, so the worktree
    // would otherwise have no dependencies at all.
    const root = repo({ 'src/app.js': VULNERABLE_APP });
    fs.mkdirSync(path.join(root, 'node_modules', 'express'), { recursive: true });
    fs.writeFileSync(path.join(root, 'node_modules', 'express', 'index.js'), 'module.exports = () => ({});', 'utf8');
    fs.writeFileSync(path.join(root, 'node_modules', 'marker.txt'), 'host-only', 'utf8');

    const sandbox = new WorktreeSandbox({ rootDir: root });
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: true });

    expect(handle.nodeModulesLinked).toBe(true);
    expect(fs.readFileSync(path.join(handle.rootDir, 'node_modules', 'marker.txt'), 'utf8')).toBe('host-only');

    await sandbox.destroy(handle);
    // The host copy must survive.
    expect(fs.existsSync(path.join(root, 'node_modules', 'marker.txt'))).toBe(true);
  });

  it('runs commands with a sanitized environment and a timeout', async () => {
    const root = repo(FILES);
    const sandbox = new WorktreeSandbox({ rootDir: root, timeoutMs: 2_000 });
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });

    const ok = await sandbox.exec(handle, process.execPath, ['-e', 'process.stdout.write(process.env.NODE_ENV + "/" + process.env.TZ)']);
    expect(ok.exitCode).toBe(0);
    expect(ok.stdout).toBe('test/UTC');

    const slow = await sandbox.exec(handle, process.execPath, ['-e', 'setInterval(() => {}, 1000);']);
    expect(slow.timedOut).toBe(true);

    await sandbox.destroy(handle);
  });

  it('cleans up when preparing fails', async () => {
    const root = repo(FILES);
    const sandbox = new WorktreeSandbox({ rootDir: root });
    const before = git(root, ['worktree', 'list']).split('\n').filter(Boolean).length;

    await expect(
      sandbox.prepare({ rootDir: path.join(root, 'missing'), applyStagedDiff: false, linkNodeModules: false }),
    ).rejects.toThrow(/unavailable/);

    expect(git(root, ['worktree', 'list']).split('\n').filter(Boolean).length).toBe(before);
    expect(sandbox.activeSandboxes).toEqual([]);
  });

  it('reaps orphaned worktrees older than the TTL', async () => {
    const root = repo(FILES);
    const worktrees = path.join(root, '.proofgate', 'worktrees');
    const orphan = path.join(worktrees, 'orphaned');
    fs.mkdirSync(orphan, { recursive: true });
    fs.writeFileSync(path.join(orphan, 'file.txt'), 'stale', 'utf8');

    const old = Date.now() - WORKTREE_TTL_MS - 60_000;
    fs.utimesSync(orphan, new Date(old), new Date(old));

    const reaped: string[] = [];
    const sandbox = new WorktreeSandbox({ rootDir: root, onReap: (dir) => reaped.push(dir) });

    expect(sandbox.reap()).toBe(1);
    expect(reaped).toEqual([orphan]);
    expect(fs.existsSync(orphan)).toBe(false);
  });

  it('leaves fresh worktrees alone', () => {
    const root = repo(FILES);
    const worktrees = path.join(root, '.proofgate', 'worktrees');
    const fresh = path.join(worktrees, 'fresh');
    fs.mkdirSync(fresh, { recursive: true });

    const sandbox = new WorktreeSandbox({ rootDir: root });
    expect(sandbox.reap()).toBe(0);
    expect(fs.existsSync(fresh)).toBe(true);
  });
});
