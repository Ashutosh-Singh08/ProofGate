import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyze } from '@proofgate/core';
import type { AdvisoryResult, Finding, FixProposal, LLMProvider, RepoConfigSuggestion } from '@proofgate/types';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { DEFAULT_SANDBOX_IMAGE, DOCKER_SANDBOX_TTL_MS, DockerSandbox } from '../src/sandbox/docker-sandbox';
import { verifyFinding } from '../src/verify-loop';
import { DB_MODULE, EXPLOIT_TEST, EXPRESS_PACKAGE, FIXED_APP, git, makeRepo, removeRepo, VULNERABLE_APP, writeFiles } from './helpers';

/**
 * Real Docker tests.
 *
 * Nothing here is mocked: the daemon is probed, the sandbox image is built and
 * actual containers are started, executed and removed. When the daemon or the
 * image is unavailable the docker-dependent suites are skipped **with the real
 * reason printed**, and an always-running contract suite still checks that
 * `available()` reports that state honestly.
 */

const IMAGE = DEFAULT_SANDBOX_IMAGE;
const DOCKERFILE = path.join(__dirname, '..', 'src', 'sandbox', 'Dockerfile');
const WORKSPACES = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-docker-workspaces-'));

interface Attempt {
  ok: boolean;
  out: string;
}

function tryExec(command: string, args: string[], timeout = 120_000): Attempt {
  try {
    return { ok: true, out: execFileSync(command, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout }) };
  } catch (error) {
    const stderr = (error as { stderr?: string | Buffer }).stderr;
    return { ok: false, out: `${stderr !== undefined ? String(stderr) : ''}${(error as Error).message}`.trim() };
  }
}

function skipMessage(reason: string): void {
  // eslint-disable-next-line no-console
  console.warn(`[docker-sandbox.test] docker suites skipped: ${reason}`);
}

const daemonProbe = tryExec('docker', ['info', '--format', '{{.ServerVersion}}|{{.OSType}}'], 60_000);
const daemonOs = daemonProbe.ok ? daemonProbe.out.trim().split('|')[1] : '';
const daemonVersion = daemonProbe.ok ? daemonProbe.out.trim().split('|')[0] : '';
const dockerReady = daemonProbe.ok && daemonOs === 'linux';

let skipReason = dockerReady ? '' : `the daemon is not usable (${daemonProbe.out.split('\n')[0] || 'docker info failed'})`;
let imageBuilt = { ok: false, out: 'not attempted' } as Attempt;

if (dockerReady) {
  const present = tryExec('docker', ['image', 'inspect', IMAGE], 60_000);
  imageBuilt = present.ok ? { ok: true, out: 'already present' } : tryExec('docker', ['build', '--tag', IMAGE, '--file', DOCKERFILE, path.dirname(DOCKERFILE)], 900_000);
  if (!imageBuilt.ok) skipReason = `the sandbox image ${IMAGE} could not be built: ${imageBuilt.out.split('\n').slice(-3).join(' ')}`;
}

const dockerEnabled = dockerReady && imageBuilt.ok;
if (!dockerEnabled) skipMessage(skipReason);

/** Only the dependency-cache test needs the npm registry from inside a container. */
const registryReachable = dockerEnabled
  ? tryExec('docker', ['run', '--rm', '--network=bridge', IMAGE, 'sh', '-c', 'wget -q -O /dev/null https://registry.npmjs.org/is-number'], 180_000).ok
  : false;

const dockerDescribe = dockerEnabled ? describe : describe.skip;

/* ------------------------------------------------------------------ setup */

const dirs: string[] = [];
const sandboxes: DockerSandbox[] = [];
const containers: string[] = [];

function repo(files: Record<string, string> = {}): string {
  const dir = makeRepo({ ...EXPRESS_PACKAGE, 'src/app.js': VULNERABLE_APP, 'src/db.js': DB_MODULE, ...files });
  dirs.push(dir);
  return dir;
}

function dock(rootDir: string, options: Partial<ConstructorParameters<typeof DockerSandbox>[0]> = {}): DockerSandbox {
  const sandbox = new DockerSandbox({ rootDir, workspacesDir: WORKSPACES, image: IMAGE, ...options });
  sandboxes.push(sandbox);
  return sandbox;
}

function listContainers(): string[] {
  const out = tryExec('docker', ['ps', '--all', '--quiet', '--filter', 'label=proofgate.sandbox=1']);
  return out.ok ? out.out.split('\n').map((line) => line.trim()).filter(Boolean) : [];
}

function containerExists(name: string): boolean {
  const out = tryExec('docker', ['ps', '--all', '--filter', `name=^/${name}$`, '--format', '{{.Names}}']);
  return out.ok && out.out.trim().split('\n').some((line) => line.trim() === name);
}

async function waitFor(predicate: () => boolean, timeoutMs = 30_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return predicate();
}

afterEach(async () => {
  for (const sandbox of sandboxes.splice(0)) {
    for (const id of sandbox.activeSandboxes) {
      await sandbox.destroy({ id, rootDir: path.join(WORKSPACES, id, 'scratch'), nodeModulesLinked: false }).catch(() => undefined);
    }
  }
  // Only containers this suite created are ever removed.
  for (const name of containers.splice(0)) tryExec('docker', ['rm', '--force', '--volumes', name], 60_000);
  while (dirs.length > 0) removeRepo(dirs.pop()!);
});

afterAll(() => {
  for (const name of containers) tryExec('docker', ['rm', '--force', '--volumes', name], 60_000);
  fs.rmSync(WORKSPACES, { recursive: true, force: true });
  const leftovers = listContainers();
  if (leftovers.length > 0) skipMessage(`leftover labelled containers after the suite: ${leftovers.join(', ')}`);
});

/* ---------------------------------------------------------------- contract */

describe('DockerSandbox availability contract', () => {
  it('reports a missing docker binary honestly', async () => {
    const root = repo();
    const availability = await new DockerSandbox({ rootDir: root, docker: 'proofgate-no-such-docker-binary' }).available();
    expect(availability.ok).toBe(false);
    expect(availability.reason).toMatch(/daemon is not reachable/);
  });

  it('reports a missing image honestly', async () => {
    if (!dockerEnabled) {
      expect(skipReason).not.toBe('');
      return;
    }
    const root = repo();
    const availability = await new DockerSandbox({ rootDir: root, image: 'proofgate/does-not-exist:none' }).available();
    expect(availability.ok).toBe(false);
    expect(availability.reason).toMatch(/is not present/);
  }, 90_000);

  it('reports a non-git directory honestly', async () => {
    if (!dockerEnabled) return;
    const plain = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-plain-'));
    dirs.push(plain);
    const availability = await new DockerSandbox({ rootDir: plain }).available();
    expect(availability.ok).toBe(false);
    expect(availability.reason).toMatch(/not a git work tree/);
  }, 90_000);
});

/* ------------------------------------------------------------ real docker */

dockerDescribe(`DockerSandbox (daemon ${daemonVersion}, image ${IMAGE})`, () => {
  it('is available inside a git work tree and prepares a running container', async () => {
    const root = repo();
    const sandbox = dock(root);

    expect((await sandbox.available()).ok).toBe(true);

    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    expect(handle.rootDir).toBe(path.join(WORKSPACES, handle.id, 'scratch'));
    expect(fs.existsSync(path.join(handle.rootDir, 'src', 'app.js'))).toBe(true);
    expect(fs.existsSync(path.join(handle.pristineDir, 'src', 'app.js'))).toBe(true);
    expect(containerExists(handle.containerName)).toBe(true);
    expect(sandbox.activeSandboxes).toContain(handle.id);

    await sandbox.destroy(handle);
    expect(containerExists(handle.containerName)).toBe(false);
    expect(fs.existsSync(path.join(WORKSPACES, handle.id))).toBe(false);
    expect(sandbox.activeSandboxes).toEqual([]);
  }, 180_000);

  it('does not disturb the host repository', async () => {
    const root = repo();
    const sandbox = dock(root);
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    const write = await sandbox.exec(handle, 'node', ['-e', "require('fs').writeFileSync('src/app.js', 'clobbered by the container')"]);
    expect(write.exitCode).toBe(0);
    // The host file is untouched even though the sandbox copy was rewritten.
    expect(fs.readFileSync(path.join(root, 'src', 'app.js'), 'utf8')).toBe(VULNERABLE_APP);
    expect(git(root, ['status', '--porcelain']).trim()).toBe('');
    // No worktree was registered either (the export is a clone, not a worktree).
    expect(git(root, ['worktree', 'list']).split('\n').filter(Boolean)).toHaveLength(1);

    await sandbox.destroy(handle);
  }, 180_000);

  it('applies the staged diff into the sandbox only', async () => {
    const root = repo();
    writeFiles(root, { 'src/app.js': `${VULNERABLE_APP}\n// staged change\n` });
    git(root, ['add', 'src/app.js']);

    const sandbox = dock(root);
    const withDiff = await sandbox.prepare({ rootDir: root, applyStagedDiff: true, linkNodeModules: false });
    containers.push(withDiff.containerName);
    expect(fs.readFileSync(path.join(withDiff.rootDir, 'src', 'app.js'), 'utf8')).toContain('// staged change');

    const withoutDiff = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(withoutDiff.containerName);
    expect(fs.readFileSync(path.join(withoutDiff.rootDir, 'src', 'app.js'), 'utf8')).not.toContain('// staged change');

    await sandbox.destroy(withDiff);
    await sandbox.destroy(withoutDiff);
  }, 180_000);

  it('runs node inside the container with a sanitized environment', async () => {
    const root = repo();
    const sandbox = dock(root);
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    const version = await sandbox.exec(handle, 'node', ['--version']);
    expect(version.exitCode).toBe(0);
    expect(version.stdout.trim()).toMatch(/^v\d+\.\d+\.\d+$/);

    process.env.PROOFGATE_TEST_SECRET = 'super-secret-host-value';
    const env = await sandbox.exec(handle, 'node', [
      '-e',
      'process.stdout.write(JSON.stringify({ node_env: process.env.NODE_ENV, tz: process.env.TZ, secret: process.env.PROOFGATE_TEST_SECRET ?? null, path: process.env.PATH }))',
    ]);
    delete process.env.PROOFGATE_TEST_SECRET;

    expect(env.exitCode).toBe(0);
    const parsed = JSON.parse(env.stdout) as { node_env: string; tz: string; secret: string | null; path: string };
    expect(parsed.node_env).toBe('test');
    expect(parsed.tz).toBe('UTC');
    expect(parsed.secret).toBeNull();
    expect(parsed.path).toContain('/usr/local/bin');
    expect(parsed.path).not.toMatch(/[A-Za-z]:\\/);

    await sandbox.destroy(handle);
  }, 180_000);

  it('isolates the network: an outbound request fails inside --network=none', async () => {
    const root = repo();
    const sandbox = dock(root);
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    const result = await sandbox.exec(
      handle,
      'node',
      ['-e', "fetch('https://registry.npmjs.org/').then(() => { console.log('REACHED'); process.exit(1); }).catch((error) => { console.log('BLOCKED ' + (error.cause?.code ?? error.message)); process.exit(0); })"],
      { timeoutMs: 30_000 },
    );

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('BLOCKED');
    expect(result.stdout).not.toContain('REACHED');

    // Loopback still works, otherwise no exploit test could ever run.
    const loopback = await sandbox.exec(handle, 'node', [
      '-e',
      "const http = require('http'); const server = http.createServer((_, res) => res.end('ok')); server.listen(0, '127.0.0.1', () => { http.get({ host: '127.0.0.1', port: server.address().port }, (res) => { let body = ''; res.on('data', (c) => (body += c)); res.on('end', () => { console.log('LOOPBACK ' + body); server.close(); }); }); });",
    ]);
    expect(loopback.exitCode).toBe(0);
    expect(loopback.stdout).toContain('LOOPBACK ok');

    await sandbox.destroy(handle);
  }, 180_000);

  it('keeps the container root read-only and the pristine workspace immutable', async () => {
    const root = repo();
    const sandbox = dock(root);
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    const rootWrite = await sandbox.exec(handle, 'node', ["-e", "require('fs').writeFileSync('/etc/proofgate-escape', 'x')"]);
    expect(rootWrite.exitCode).not.toBe(0);
    expect(`${rootWrite.stdout}\n${rootWrite.stderr}`).toMatch(/EROFS|read-only file system/i);

    const pristineWrite = await sandbox.exec(handle, 'node', ["-e", "require('fs').writeFileSync('/workspace/src/app.js', 'nope')"]);
    expect(pristineWrite.exitCode).not.toBe(0);
    expect(`${pristineWrite.stdout}\n${pristineWrite.stderr}`).toMatch(/EROFS|read-only file system|permission denied/i);

    const scratchWrite = await sandbox.exec(handle, 'node', ["-e", "require('fs').writeFileSync('/scratch/src/app.js', require('fs').readFileSync('/scratch/src/app.js','utf8') + '\\n// patched\\n')"]);
    expect(scratchWrite.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(handle.rootDir, 'src', 'app.js'), 'utf8')).toContain('// patched');
    expect(fs.readFileSync(path.join(handle.pristineDir, 'src', 'app.js'), 'utf8')).not.toContain('// patched');

    const tmpWrite = await sandbox.exec(handle, 'node', ["-e", "require('fs').writeFileSync('/tmp/scratch-file', 'x'); console.log('TMP OK')"]);
    expect(tmpWrite.exitCode).toBe(0);
    expect(tmpWrite.stdout).toContain('TMP OK');

    await sandbox.destroy(handle);
  }, 180_000);

  it('never interpolates arguments into a shell', async () => {
    const root = repo();
    const sandbox = dock(root);
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    const payload = '$(touch /scratch/pwned); `touch /scratch/pwned2`; echo hacked';
    const result = await sandbox.exec(handle, 'node', ['-e', 'process.stdout.write(process.argv[1])', payload]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe(payload);
    expect(fs.existsSync(path.join(handle.rootDir, 'pwned'))).toBe(false);
    expect(fs.existsSync(path.join(handle.rootDir, 'pwned2'))).toBe(false);

    await sandbox.destroy(handle);
  }, 180_000);

  it('kills the container on timeout and refuses to run afterwards', async () => {
    const root = repo();
    const sandbox = dock(root, { timeoutMs: 3_000 });
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    const slow = await sandbox.exec(handle, 'sh', ['-c', 'sleep 60']);
    expect(slow.timedOut).toBe(true);
    expect(slow.exitCode).toBe(124);
    expect(slow.stderr).toMatch(/killed and removed/);

    expect(await waitFor(() => !containerExists(handle.containerName))).toBe(true);

    await expect(sandbox.exec(handle, 'node', ['--version'])).rejects.toThrow(/removed after an earlier timeout/);

    // destroy() stays idempotent even though the container is already gone.
    await sandbox.destroy(handle);
    await sandbox.destroy(handle);
    expect(fs.existsSync(path.join(WORKSPACES, handle.id))).toBe(false);
  }, 180_000);

  it('reaps stale workspaces and containers but leaves fresh and active ones', async () => {
    const root = repo();
    const reaped: string[] = [];
    const sandbox = dock(root, { onReap: (what) => reaped.push(what) });
    const handle = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: false });
    containers.push(handle.containerName);

    const staleId = '00000000-0000-4000-8000-00000000dead';
    const staleDir = path.join(WORKSPACES, staleId);
    fs.mkdirSync(staleDir, { recursive: true });
    fs.writeFileSync(path.join(staleDir, 'file.txt'), 'stale', 'utf8');
    const old = new Date(Date.now() - DOCKER_SANDBOX_TTL_MS - 60_000);
    fs.utimesSync(staleDir, old, old);

    const freshDir = path.join(WORKSPACES, '11111111-1111-4111-8111-111111111111');
    fs.mkdirSync(freshDir, { recursive: true });

    const staleContainer = `proofgate-sandbox-${staleId}`;
    const started = tryExec('docker', [
      'run',
      '--detach',
      '--name',
      staleContainer,
      '--label',
      'proofgate.sandbox=1',
      '--label',
      `proofgate.sandbox-id=${staleId}`,
      '--network=none',
      IMAGE,
      'tail',
      '-f',
      '/dev/null',
    ]);
    expect(started.ok).toBe(true);
    containers.push(staleContainer);

    // 1. with the real clock the aged workspace is reaped together with the
    //    container that owns it; the fresh directory and this instance's live
    //    sandbox are left alone.
    expect(sandbox.reap()).toBe(1);
    expect(fs.existsSync(staleDir)).toBe(false);
    expect(containerExists(staleContainer)).toBe(false);
    expect(fs.existsSync(freshDir)).toBe(true);
    expect(containerExists(handle.containerName)).toBe(true);
    expect(reaped.some((entry) => entry.includes(staleId))).toBe(true);

    // 2. a container whose workspace is already gone cannot be aged, so the
    //    reaper's `now` parameter is used to prove the container TTL branch.
    const orphanId = '22222222-2222-4222-8222-22222222beef';
    const orphanContainer = `proofgate-sandbox-${orphanId}`;
    const orphan = tryExec('docker', [
      'run',
      '--detach',
      '--name',
      orphanContainer,
      '--label',
      'proofgate.sandbox=1',
      '--label',
      `proofgate.sandbox-id=${orphanId}`,
      '--network=none',
      IMAGE,
      'tail',
      '-f',
      '/dev/null',
    ]);
    expect(orphan.ok).toBe(true);
    containers.push(orphanContainer);

    expect(sandbox.reap()).toBe(0);
    expect(containerExists(orphanContainer)).toBe(true);

    const removed = sandbox.reap(Date.now() + DOCKER_SANDBOX_TTL_MS + 60_000);
    expect(removed).toBeGreaterThanOrEqual(1);
    expect(containerExists(orphanContainer)).toBe(false);
    // The active sandbox is never reaped by its own instance.
    expect(containerExists(handle.containerName)).toBe(true);

    await sandbox.destroy(handle);
  }, 180_000);

  it.skipIf(!registryReachable)('warms the dependency volume once and reuses it', async () => {
    const lock = JSON.stringify(
      {
        name: 'deps-fixture',
        version: '1.0.0',
        lockfileVersion: 3,
        requires: true,
        packages: {
          '': { name: 'deps-fixture', version: '1.0.0', dependencies: { 'is-number': '7.0.0' } },
          'node_modules/is-number': {
            version: '7.0.0',
            resolved: 'https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz',
            integrity: 'sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==',
            license: 'MIT',
            engines: { node: '>=0.12.0' },
          },
        },
      },
      null,
      2,
    );
    const root = repo({
      'package.json': JSON.stringify({ name: 'deps-fixture', version: '1.0.0', private: true, dependencies: { 'is-number': '7.0.0' } }, null, 2),
      'package-lock.json': lock,
    });

    // Deterministic starting point: this exact fixture must exercise a real miss.
    const volume = `proofgate-deps-${createHash('sha256').update(fs.readFileSync(path.join(root, 'package-lock.json'))).digest('hex')}`;
    tryExec('docker', ['volume', 'rm', volume], 60_000);

    const notes: string[] = [];
    const sandbox = dock(root, { onLog: (line) => notes.push(line) });

    const first = await sandbox.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: true });
    containers.push(first.containerName);
    expect(first.deps.state).toBe('miss');
    expect(first.deps.manager).toBe('npm');
    expect(first.deps.volume).toMatch(/^proofgate-deps-[0-9a-f]{64}$/);
    expect(notes.join('\n')).toMatch(/deps cache miss/);
    expect(first.notes.join('\n')).toMatch(/deps cache miss/);

    const installed = await sandbox.exec(first, 'node', ['-e', "console.log('IS-NUMBER ' + require('is-number')('42'))"]);
    expect(installed.exitCode).toBe(0);
    expect(installed.stdout).toContain('IS-NUMBER true');

    // A second, independent sandbox instance must hit the warm volume.
    const second = dock(root);
    const warm = await second.prepare({ rootDir: root, applyStagedDiff: false, linkNodeModules: true });
    containers.push(warm.containerName);
    expect(warm.deps.state).toBe('hit');
    expect(warm.deps.volume).toBe(first.deps.volume);
    expect(warm.notes.join('\n')).toMatch(/deps cache hit/);

    const reused = await second.exec(warm, 'node', ['-e', "console.log('IS-NUMBER ' + require('is-number')('42'))"]);
    expect(reused.exitCode).toBe(0);
    expect(reused.stdout).toContain('IS-NUMBER true');

    await sandbox.destroy(first);
    await second.destroy(warm);
    tryExec('docker', ['volume', 'rm', first.deps.volume!], 60_000);
  }, 600_000);
});

/* ---------------------------------------------------------- end-to-end */

function sqliFinding(root: string): Finding {
  const scan = analyze({ rootDir: root, mode: 'full', cacheDir: null, decisionsPath: null });
  const finding = scan.findings.find((candidate) => candidate.ruleId === 'sqli');
  if (!finding) throw new Error('fixture produced no sqli finding');
  return finding;
}

function diffOf(dir: string, rel: string, content: string): string {
  const target = path.join(dir, ...rel.split('/'));
  const original = fs.readFileSync(target, 'utf8');
  fs.writeFileSync(target, content, 'utf8');
  const diff = git(dir, ['diff', '--', rel]);
  fs.writeFileSync(target, original, 'utf8');
  return diff;
}

function mockProvider(proposal: FixProposal): LLMProvider {
  return {
    name: 'mock',
    async explainFinding(): Promise<AdvisoryResult> {
      return { explanation: '', escalateToHuman: false, confidenceNote: '' };
    },
    async synthesizeFix(): Promise<FixProposal> {
      return proposal;
    },
    async profileRepo(): Promise<RepoConfigSuggestion> {
      return { authMiddleware: [], sanitizerCalls: [], notes: [] };
    },
  };
}

dockerDescribe('verifyFinding over DockerSandbox', () => {
  it('reaches VERIFIED on the vulnerable express fixture', async () => {
    const root = repo();
    const finding = sqliFinding(root);
    const diff = diffOf(root, 'src/app.js', FIXED_APP);

    const sandbox = dock(root, { timeoutMs: 120_000 });
    const result = await verifyFinding({
      rootDir: root,
      finding,
      provider: mockProvider({ diff, rationale: 'parameterise the query', exploitTest: EXPLOIT_TEST, confidence: 'high' }),
      sandbox,
      linkNodeModules: false,
      timeoutMs: 120_000,
    });

    if (result.status !== 'VERIFIED') {
      // Never weaken the loop to make a test pass: print what actually happened.
      // eslint-disable-next-line no-console
      console.error(JSON.stringify(result, null, 2).slice(0, 8000));
    }

    expect(result.status).toBe('VERIFIED');
    expect(result.attempts).toBe(1);
    expect(result.patchDiff).toContain('src/app.js');
    expect(result.logs.find((entry) => entry.step === 'exploit-before')?.ok).toBe(true);
    expect(result.logs.find((entry) => entry.step === 'exploit-after')?.ok).toBe(true);
    expect(result.logs.find((entry) => entry.step === 'rescan')?.ok).toBe(true);
    expect(result.logs.find((entry) => entry.step === 'cleanup')?.ok).toBe(true);

    // The host repository is left exactly as it was.
    expect(git(root, ['status', '--porcelain']).trim()).toBe('');
    expect(git(root, ['worktree', 'list']).split('\n').filter(Boolean)).toHaveLength(1);
    expect(sandbox.activeSandboxes).toEqual([]);
  }, 600_000);
});
