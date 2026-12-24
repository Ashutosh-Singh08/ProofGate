import { gunzipSync, gzipSync } from 'node:zlib';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createVerify, generateKeyPairSync } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { GitHubApiError, GitHubClient, splitFullName } from '../src/github/client';
import { OAuthClient, OAuthError, OAuthNotConfiguredError } from '../src/github/oauth';
import { createGitHubTarballRepoSource } from '../src/repo-source/github-tarball';
import { createRepoSource } from '../src/repo-source';
import { loadConfig } from '../src/config';
import { extractTarGz, readTarEntries } from '../src/util/tar';
import { createLogger } from '../src/logger';
import { fakeFetch } from './helpers';

const logger = createLogger({ level: 'silent' });

/* ------------------------------------------------------------- tar fixture */

interface TarEntryInput {
  name: string;
  type: 'file' | 'dir';
  content?: string;
  /** Stored in the GNU `prefix` field to build long paths. */
  prefix?: string;
}

function tarHeader(name: string, size: number, typeFlag: string, prefix = ''): Buffer {
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, 'utf8');
  header.write('0000644\0', 100, 8, 'ascii');
  header.write('0000000\0', 108, 8, 'ascii');
  header.write('0000000\0', 116, 8, 'ascii');
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
  header.write(`${Math.floor(Date.now() / 1000).toString(8).padStart(11, '0')}\0`, 136, 12, 'ascii');
  header.write('        ', 148, 8, 'ascii'); // checksum placeholder
  header.write(typeFlag, 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  if (prefix) header.write(prefix, 345, 155, 'utf8');

  let checksum = 0;
  for (const byte of header) checksum += byte;
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return header;
}

function buildTarGz(entries: TarEntryInput[]): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    const content = Buffer.from(entry.content ?? '', 'utf8');
    chunks.push(tarHeader(entry.name, entry.type === 'file' ? content.length : 0, entry.type === 'file' ? '0' : '5', entry.prefix ?? ''));
    if (entry.type === 'file') {
      chunks.push(content);
      const padding = (512 - (content.length % 512)) % 512;
      if (padding > 0) chunks.push(Buffer.alloc(padding));
    }
  }
  chunks.push(Buffer.alloc(512), Buffer.alloc(512));
  return gzipSync(Buffer.concat(chunks));
}

describe('tar extraction', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  function tempDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-tar-'));
    tempDirs.push(dir);
    return dir;
  }

  it('reads entries and extracts files and directories', () => {
    const archive = buildTarGz([
      { name: 'acme-api-sha/', type: 'dir' },
      { name: 'acme-api-sha/src/app.js', type: 'file', content: 'module.exports = 1;\n' },
      { name: 'acme-api-sha/package.json', type: 'file', content: '{}\n' },
    ]);

    expect(readTarEntries(gunzipForReading(archive)).map((entry) => entry.name)).toEqual([
      'acme-api-sha/',
      'acme-api-sha/src/app.js',
      'acme-api-sha/package.json',
    ]);

    const dest = tempDir();
    const result = extractTarGz(archive, dest, { stripComponents: 1 });
    expect(result.files).toBe(2);
    expect(result.directories).toBe(0);
    expect(fs.readFileSync(path.join(dest, 'src', 'app.js'), 'utf8')).toBe('module.exports = 1;\n');
    expect(fs.readFileSync(path.join(dest, 'package.json'), 'utf8')).toBe('{}\n');
  });

  it('refuses to write outside the destination directory', () => {
    const archive = buildTarGz([
      { name: 'root/', type: 'dir' },
      { name: '../escaped.js', type: 'file', content: 'evil' },
      { name: 'ok.js', type: 'file', content: 'fine' },
    ]);

    const dest = tempDir();
    const result = extractTarGz(archive, dest);

    expect(result.skipped).toContain('../escaped.js');
    expect(fs.existsSync(path.join(path.dirname(dest), 'escaped.js'))).toBe(false);
    expect(fs.existsSync(path.join(dest, '..', 'escaped.js'))).toBe(false);
    expect(fs.readFileSync(path.join(dest, 'ok.js'), 'utf8')).toBe('fine');

    // Stripping components cannot be used to escape either: the entry lands
    // inside the destination, never above it.
    const strippedDest = tempDir();
    extractTarGz(archive, strippedDest, { stripComponents: 1 });
    expect(fs.existsSync(path.join(path.dirname(strippedDest), 'escaped.js'))).toBe(false);
    expect(fs.existsSync(path.join(strippedDest, 'escaped.js'))).toBe(true);
  });

  it('supports long names through the ustar prefix field', () => {
    const archive = buildTarGz([
      { name: 'very-long-file-name.ts', type: 'file', content: 'export {};\n', prefix: 'deeply/nested/directory/with/a/long/path' },
    ]);

    const dest = tempDir();
    extractTarGz(archive, dest);
    expect(fs.existsSync(path.join(dest, 'deeply', 'nested', 'directory', 'with', 'a', 'long', 'path', 'very-long-file-name.ts'))).toBe(true);
  });
});

function gunzipForReading(archive: Buffer): Buffer {
  // `readTarEntries` works on an uncompressed tar; decompression is what
  // `extractTarGz` does internally.
  return gunzipSync(archive);
}

describe('GitHubClient', () => {
  it('refuses every call when no credentials are configured', async () => {
    const stub = fakeFetch(() => {
      throw new Error('fetch must not be called');
    });
    const client = new GitHubClient({ fetchImpl: stub.impl });

    expect(client.configured).toBe(false);

    const calls: Array<() => Promise<unknown>> = [
      () => client.getInstallationToken(1),
      () => client.createCheckRun({ owner: 'a', repo: 'b', name: 'ProofGate', headSha: 'sha', status: 'completed' }),
      () => client.updateCheckRun({ owner: 'a', repo: 'b', checkRunId: 1, status: 'completed' }),
      () => client.listIssueComments({ owner: 'a', repo: 'b', issueNumber: 1 }),
      () => client.upsertPrComment({ owner: 'a', repo: 'b', issueNumber: 1, body: 'x', marker: 'm' }),
      () => client.downloadTarball({ owner: 'a', repo: 'b', ref: 'main' }),
      () => client.uploadSarif({ owner: 'a', repo: 'b', commitSha: 'sha', ref: 'refs/heads/main', sarifGzipBase64: 'x' }),
    ];

    for (const call of calls) {
      await expect(call()).rejects.toThrow(/GitHub credentials are not configured/);
    }
    expect(stub.calls).toHaveLength(0);
  });

  it('mints a signed App JWT to obtain an installation token and caches it', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    let tokenCalls = 0;
    const stub = fakeFetch((url) => {
      if (url.endsWith('/app/installations/77/access_tokens')) {
        tokenCalls += 1;
        return { body: { token: 'ghs_installation', expires_at: '2099-01-01T00:00:00Z' } };
      }
      return { status: 404, body: {} };
    });

    const client = new GitHubClient({ appId: 12345, privateKey: pem, fetchImpl: stub.impl, now: () => 1_700_000_000_000 });

    const first = await client.getInstallationToken(77);
    expect(first.token).toBe('ghs_installation');
    expect(first.expiresAt).toBe('2099-01-01T00:00:00.000Z');

    const authorization = new Headers(stub.calls[0]!.init.headers as ConstructorParameters<typeof Headers>[0]).get('authorization')!;
    expect(authorization.startsWith('Bearer ')).toBe(true);

    const jwt = authorization.slice('Bearer '.length);
    const [header, payload, signature] = jwt.split('.');
    expect(JSON.parse(Buffer.from(header!, 'base64url').toString('utf8'))).toEqual({ alg: 'RS256', typ: 'JWT' });

    const claims = JSON.parse(Buffer.from(payload!, 'base64url').toString('utf8')) as { iss: string; iat: number; exp: number };
    expect(claims.iss).toBe('12345');
    expect(claims.exp).toBeGreaterThan(claims.iat);

    const verifier = createVerify('RSA-SHA256');
    verifier.update(`${header}.${payload}`);
    verifier.end();
    expect(verifier.verify(publicKey, Buffer.from(signature!, 'base64url'))).toBe(true);

    await client.getInstallationToken(77);
    expect(tokenCalls).toBe(1);
  });

  it('accepts a private key whose newlines were escaped for an environment variable', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const escaped = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString().replace(/\n/g, '\\n');

    const stub = fakeFetch((url) => {
      if (url.endsWith('/app/installations/5/access_tokens')) {
        return { body: { token: 'ghs_installation', expires_at: '2099-01-01T00:00:00Z' } };
      }
      return { status: 404, body: {} };
    });

    const client = new GitHubClient({
      appId: 12345,
      privateKey: escaped,
      fetchImpl: stub.impl,
      now: () => 1_700_000_000_000,
    });

    await client.getInstallationToken(5);

    const authorization = new Headers(stub.calls[0]!.init.headers as ConstructorParameters<typeof Headers>[0]).get('authorization')!;
    const [header, payload, signature] = authorization.slice('Bearer '.length).split('.');
    const verifier = createVerify('RSA-SHA256');
    verifier.update(`${header}.${payload}`);
    verifier.end();
    expect(verifier.verify(publicKey, Buffer.from(signature!, 'base64url'))).toBe(true);
  });

  it('creates and updates check runs with the documented payloads', async () => {
    const stub = fakeFetch((url, init) => {
      if (url.endsWith('/check-runs')) {
        expect(init.method).toBe('POST');
        return { body: { id: 900, html_url: 'https://github.com/run/900' } };
      }
      if (url.includes('/check-runs/900')) {
        expect(init.method).toBe('PATCH');
        return { body: { id: 900 } };
      }
      return { status: 404, body: {} };
    });

    const client = new GitHubClient({ token: 'gho_static', fetchImpl: stub.impl });

    const created = await client.createCheckRun({
      owner: 'acme',
      repo: 'api',
      name: 'ProofGate',
      headSha: 'sha-1',
      status: 'completed',
      conclusion: 'failure',
      title: 'ProofGate BLOCK',
      summary: '2 blocking finding(s)',
      externalId: 'scan-1',
    });
    expect(created).toEqual({ id: 900, htmlUrl: 'https://github.com/run/900' });

    const body = JSON.parse(String(stub.calls[0]!.init.body));
    expect(body).toMatchObject({
      name: 'ProofGate',
      head_sha: 'sha-1',
      status: 'completed',
      conclusion: 'failure',
      external_id: 'scan-1',
      output: { title: 'ProofGate BLOCK', summary: '2 blocking finding(s)' },
    });

    const headers = new Headers(stub.calls[0]!.init.headers as ConstructorParameters<typeof Headers>[0]);
    expect(headers.get('authorization')).toBe('Bearer gho_static');
    expect(headers.get('x-github-api-version')).toBe('2022-11-28');

    const updated = await client.updateCheckRun({
      owner: 'acme',
      repo: 'api',
      checkRunId: 900,
      status: 'completed',
      conclusion: 'success',
    });
    expect(updated.id).toBe(900);
  });

  it('never reports success when GitHub rejects the request', async () => {
    const stub = fakeFetch(() => ({ status: 403, body: { message: 'Resource not accessible by integration' } }));
    const client = new GitHubClient({ token: 'gho_static', fetchImpl: stub.impl });

    await expect(
      client.createCheckRun({ owner: 'acme', repo: 'api', name: 'ProofGate', headSha: 'sha', status: 'queued' }),
    ).rejects.toBeInstanceOf(GitHubApiError);

    const okButNoId = fakeFetch(() => ({ body: { html_url: 'x' } }));
    const second = new GitHubClient({ token: 'gho_static', fetchImpl: okButNoId.impl });
    await expect(
      second.createCheckRun({ owner: 'acme', repo: 'api', name: 'ProofGate', headSha: 'sha', status: 'queued' }),
    ).rejects.toThrow('did not return a check-run id');
  });

  it('downloads a tarball and uploads SARIF', async () => {
    const archive = buildTarGz([{ name: 'acme-api-sha/src/app.js', type: 'file', content: 'const a = 1;\n' }]);

    const stub = fakeFetch((url) => {
      if (url.includes('/tarball/')) {
        return { bytes: archive, headers: { 'content-type': 'application/gzip' } };
      }
      if (url.endsWith('/code-scanning/sarifs')) return { body: { id: 'upload-1' } };
      return { status: 404, body: {} };
    });

    const client = new GitHubClient({ token: 'gho_static', fetchImpl: stub.impl });

    const tarball = await client.downloadTarball({ owner: 'acme', repo: 'api', ref: 'sha-1' });
    expect(Buffer.isBuffer(tarball)).toBe(true);
    expect(tarball.length).toBeGreaterThan(0);

    const upload = await client.uploadSarif({
      owner: 'acme',
      repo: 'api',
      commitSha: 'sha-1',
      ref: 'refs/heads/main',
      sarifGzipBase64: 'ZGF0YQ==',
    });
    expect(upload).toEqual({ id: 'upload-1' });

    const body = JSON.parse(String(stub.calls[1]!.init.body));
    expect(body).toMatchObject({ commit_sha: 'sha-1', ref: 'refs/heads/main', sarif: 'ZGF0YQ==', tool_name: 'ProofGate' });
  });
});

describe('github-tarball repository source', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  it('downloads, extracts and materialises the repository', async () => {
    const archive = buildTarGz([
      { name: 'acme-api-sha/README.md', type: 'file', content: '# fixture\n' },
      { name: 'acme-api-sha/src/app.js', type: 'file', content: 'module.exports = {};\n' },
    ]);

    const stub = fakeFetch((url) => {
      if (url.includes('/tarball/')) return { bytes: archive };
      return { status: 404, body: {} };
    });

    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-source-'));
    tempDirs.push(workDir);

    const source = createGitHubTarballRepoSource({
      client: new GitHubClient({ token: 'gho_static', fetchImpl: stub.impl }),
      workDir,
      logger,
    });

    const materialized = await source.materialize({
      repoFullName: 'acme/api',
      installationId: 1,
      commitSha: 'sha-1',
      baseSha: 'base',
      headRef: 'feature',
      baseRef: 'main',
    });

    expect(materialized.mode).toBe('full');
    expect(fs.readFileSync(path.join(materialized.rootDir, 'src', 'app.js'), 'utf8')).toBe('module.exports = {};\n');
    expect(fs.existsSync(path.join(materialized.rootDir, '.git'))).toBe(true);
    expect(stub.calls[0]!.url).toContain('/repos/acme/api/tarball/sha-1');

    await materialized.release();
    expect(fs.existsSync(materialized.rootDir)).toBe(false);
  });

  it('refuses to materialise without credentials', async () => {
    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-source-'));
    tempDirs.push(workDir);

    const source = createGitHubTarballRepoSource({
      client: new GitHubClient({ fetchImpl: fakeFetch(() => ({ status: 500, body: {} })).impl }),
      workDir,
      logger,
    });

    await expect(
      source.materialize({
        repoFullName: 'acme/api',
        installationId: 1,
        commitSha: 'sha-1',
        baseSha: null,
        headRef: null,
        baseRef: null,
      }),
    ).rejects.toThrow(/GitHub credentials are not configured/);
  });

  it('the factory never invents a source when GitHub is unavailable', async () => {
    const config = loadConfig({ REPO_SOURCE: 'github-tarball' });
    const source = createRepoSource({ config, logger });

    await expect(
      source.materialize({
        repoFullName: 'acme/api',
        installationId: 1,
        commitSha: 'sha',
        baseSha: null,
        headRef: null,
        baseRef: null,
      }),
    ).rejects.toThrow(/requires a configured GitHub App/);
  });
});

describe('OAuthClient', () => {
  it('builds an authorize URL and refuses without credentials', () => {
    const unconfigured = new OAuthClient({ fetchImpl: fakeFetch(() => ({ status: 500, body: {} })).impl });
    expect(unconfigured.configured).toBe(false);
    expect(() => unconfigured.authorizeUrl('state')).toThrow(OAuthNotConfiguredError);

    const configured = new OAuthClient({
      clientId: 'client',
      clientSecret: 'secret',
      callbackUrl: 'http://127.0.0.1:8080/api/auth/github/callback',
    });
    expect(configured.configured).toBe(true);

    const url = new URL(configured.authorizeUrl('state-123'));
    expect(url.origin + url.pathname).toBe('https://github.com/login/oauth/authorize');
    expect(url.searchParams.get('client_id')).toBe('client');
    expect(url.searchParams.get('redirect_uri')).toBe('http://127.0.0.1:8080/api/auth/github/callback');
    expect(url.searchParams.get('state')).toBe('state-123');
    expect(url.searchParams.get('scope')).toBe('read:user user:email');
  });

  it('exchanges a code and loads the profile', async () => {
    const stub = fakeFetch((url) => {
      if (url.endsWith('/login/oauth/access_token')) return { body: { access_token: 'gho_x' } };
      if (url.endsWith('/user')) return { body: { id: 5, login: 'octocat', avatar_url: null } };
      return { status: 404, body: {} };
    });

    const client = new OAuthClient({
      clientId: 'client',
      clientSecret: 'secret',
      callbackUrl: 'http://127.0.0.1:8080/cb',
      fetchImpl: stub.impl,
    });

    expect(await client.exchangeCode('the-code')).toBe('gho_x');
    expect(await client.fetchUser('gho_x')).toEqual({ id: 5, login: 'octocat', avatarUrl: null });
  });

  it('surfaces OAuth failures instead of pretending to be logged in', async () => {
    const failing = new OAuthClient({
      clientId: 'client',
      clientSecret: 'secret',
      callbackUrl: 'http://127.0.0.1:8080/cb',
      fetchImpl: fakeFetch(() => ({ status: 401, body: 'bad credentials' })).impl,
    });
    await expect(failing.exchangeCode('x')).rejects.toBeInstanceOf(OAuthError);

    const noToken = new OAuthClient({
      clientId: 'client',
      clientSecret: 'secret',
      callbackUrl: 'http://127.0.0.1:8080/cb',
      fetchImpl: fakeFetch(() => ({ body: { error: 'bad_verification_code' } })).impl,
    });
    await expect(noToken.exchangeCode('x')).rejects.toThrow(/bad_verification_code/);

    const badUser = new OAuthClient({
      clientId: 'client',
      clientSecret: 'secret',
      callbackUrl: 'http://127.0.0.1:8080/cb',
      fetchImpl: fakeFetch(() => ({ body: { login: 'octocat' } })).impl,
    });
    await expect(badUser.fetchUser('token')).rejects.toThrow(/no id\/login/);
  });
});

describe('splitFullName', () => {
  it('splits owner/repo and rejects anything else', () => {
    expect(splitFullName('acme/api')).toEqual({ owner: 'acme', repo: 'api' });
    expect(() => splitFullName('acme')).toThrow();
    expect(() => splitFullName('/api')).toThrow();
  });
});
