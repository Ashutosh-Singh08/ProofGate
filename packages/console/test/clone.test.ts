import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  CLONE_ALLOWED_HOSTS,
  CloneError,
  cloneArguments,
  cloneRepository,
  gitFailureReason,
  parseRepoUrl,
  type GitRunner,
} from '../src/clone';

let base: string;

beforeEach(() => {
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-clone-unit-'));
});

afterEach(() => {
  fs.rmSync(base, { recursive: true, force: true });
});

describe('parseRepoUrl', () => {
  it('accepts a public https link and normalises it', () => {
    expect(parseRepoUrl('https://github.com/OWASP/NodeGoat')).toEqual({
      url: 'https://github.com/OWASP/NodeGoat',
      host: 'github.com',
      owner: 'OWASP',
      name: 'NodeGoat',
    });
    expect(parseRepoUrl('  HTTPS://GitHub.com/owner/repo.git/  ')).toEqual({
      url: 'https://github.com/owner/repo',
      host: 'github.com',
      owner: 'owner',
      name: 'repo',
    });
    expect(parseRepoUrl('https://www.github.com/a/b').host).toBe('github.com');
  });

  it('accepts every host on the list, and nothing else', () => {
    for (const host of CLONE_ALLOWED_HOSTS) {
      expect(parseRepoUrl(`https://${host}/owner/repo`).host).toBe(host);
    }
    for (const host of ['example.com', 'localhost', '127.0.0.1', '169.254.169.254', 'github.com.evil.test']) {
      expect(() => parseRepoUrl(`https://${host}/owner/repo`)).toThrow(/only these hosts/);
    }
  });

  it('refuses anything that is not a plain public https link', () => {
    expect(() => parseRepoUrl('')).toThrow(/required/);
    expect(() => parseRepoUrl('   ')).toThrow(/required/);
    expect(() => parseRepoUrl('git@github.com:owner/repo.git')).toThrow(/only http/);
    expect(() => parseRepoUrl('ssh://git@github.com/owner/repo.git')).toThrow(/only http/);
    expect(() => parseRepoUrl('file:///etc/passwd')).toThrow(/only http/);
    expect(() => parseRepoUrl('ftp://github.com/owner/repo')).toThrow(/only http/);
    expect(() => parseRepoUrl('https://user:secret@github.com/owner/repo')).toThrow(/user name or password/);
    expect(() => parseRepoUrl('https://github.com:8443/owner/repo')).toThrow(/port/);
    expect(() => parseRepoUrl('https://github.com/owner/repo?x=1')).toThrow(/query or fragment/);
    expect(() => parseRepoUrl('https://github.com/owner/repo#readme')).toThrow(/query or fragment/);
    expect(() => parseRepoUrl(`https://github.com/${'a'.repeat(600)}/repo`)).toThrow(/too long/);
  });

  it('needs an owner and a repository name, and forbids path tricks', () => {
    expect(() => parseRepoUrl('https://github.com/owner')).toThrow(/owner and a repository name/);
    expect(() => parseRepoUrl('https://github.com/')).toThrow(/owner and a repository name/);
    expect(() => parseRepoUrl('https://github.com/a/b/c/d/e/f/g')).toThrow(/too many path segments/);
    expect(() => parseRepoUrl('https://github.com/../../etc/passwd')).toThrow(/not allowed/);
    expect(() => parseRepoUrl('https://github.com/owner/..%2F..')).toThrow(/not allowed/);
    expect(parseRepoUrl('https://gitlab.com/group/subgroup/repo').owner).toBe('group/subgroup');
  });
});

describe('gitFailureReason', () => {
  it('reports the reason rather than the progress line', () => {
    const stderr = [
      "Cloning into 'C:/tmp/abc-nope'...",
      'remote: Repository not found.',
      "fatal: repository 'https://github.com/owner/nope/' not found",
    ].join('\n');
    expect(gitFailureReason(stderr)).toBe("fatal: repository 'https://github.com/owner/nope/' not found");
  });

  it('falls back to the last line, strips control characters, and never returns nothing', () => {
    expect(gitFailureReason('something went wrong\n')).toBe('something went wrong');
    expect(gitFailureReason(`weird${String.fromCharCode(27)}[31m output`)).toBe('weird [31m output');
    expect(gitFailureReason('')).toBe('git could not clone that repository');
    expect(gitFailureReason('   \n  ')).toBe('git could not clone that repository');
  });
});

describe('cloneArguments', () => {
  it('is shallow, single-branch, tag-free and limited to http(s)', () => {
    const args = cloneArguments('https://github.com/owner/repo', 'C:/tmp/target');
    expect(args).toContain('clone');
    expect(args).toEqual(expect.arrayContaining(['--depth', '1', '--single-branch', '--no-tags']));
    expect(args).toEqual(expect.arrayContaining(['protocol.allow=never', 'protocol.https.allow=always']));
    // The link and the destination come after `--`, so a link cannot become an option.
    expect(args.indexOf('--')).toBeLessThan(args.indexOf('https://github.com/owner/repo'));
    expect(args[args.length - 1]).toBe('C:/tmp/target');
  });
});

describe('cloneRepository', () => {
  function writer(calls: string[][]): GitRunner {
    return async (args) => {
      calls.push(args);
      if (args.includes('clone')) {
        const destination = args[args.length - 1] as string;
        fs.mkdirSync(path.join(destination, 'src'), { recursive: true });
        fs.writeFileSync(path.join(destination, 'src', 'index.js'), 'const a = 1;');
        fs.writeFileSync(path.join(destination, 'README.md'), '# demo');
        return { stdout: '', stderr: '' };
      }
      if (args.includes('--abbrev-ref')) return { stdout: 'main\n', stderr: '' };
      return { stdout: '0123456789abcdef\n', stderr: '' };
    };
  }

  it('clones into the base directory and reports what it found', async () => {
    const calls: string[][] = [];
    const result = await cloneRepository('https://github.com/owner/repo', {
      baseDir: base,
      runGit: writer(calls),
    });

    expect(result.url).toBe('https://github.com/owner/repo');
    expect(result.host).toBe('github.com');
    expect(result.name).toBe('repo');
    expect(result.branch).toBe('main');
    expect(result.commit).toBe('0123456789abcdef');
    expect(result.files).toBe(2);
    expect(result.bytes).toBe('const a = 1;'.length + '# demo'.length);
    expect(path.dirname(result.rootDir)).toBe(path.resolve(base));
    expect(fs.existsSync(path.join(result.rootDir, 'src', 'index.js'))).toBe(true);
    expect(calls[0]).toEqual(cloneArguments('https://github.com/owner/repo', result.rootDir));
  });

  it('leaves nothing behind when git fails', async () => {
    const failing: GitRunner = async (args) => {
      if (args.includes('clone')) {
        const destination = args[args.length - 1] as string;
        fs.mkdirSync(destination, { recursive: true });
        throw new CloneError('Repository not found', 502);
      }
      return { stdout: '', stderr: '' };
    };

    await expect(cloneRepository('https://github.com/owner/missing', { baseDir: base, runGit: failing })).rejects.toThrow(
      /Repository not found/,
    );
    expect(fs.readdirSync(base)).toEqual([]);
  });

  it('deletes a clone that turns out to be too large', async () => {
    const big: GitRunner = async (args) => {
      if (args.includes('clone')) {
        const destination = args[args.length - 1] as string;
        fs.mkdirSync(destination, { recursive: true });
        fs.writeFileSync(path.join(destination, 'big.bin'), 'x'.repeat(4096));
      }
      return { stdout: '', stderr: '' };
    };

    const failure = await cloneRepository('https://github.com/owner/huge', {
      baseDir: base,
      runGit: big,
      maxBytes: 1024,
    }).catch((error: unknown) => error as CloneError);

    expect(failure).toBeInstanceOf(CloneError);
    expect((failure as CloneError).status).toBe(413);
    expect(fs.readdirSync(base)).toEqual([]);
  });

  it('refuses a link before it runs git at all', async () => {
    let called = false;
    const runner: GitRunner = async () => {
      called = true;
      return { stdout: '', stderr: '' };
    };

    await expect(cloneRepository('https://example.com/owner/repo', { baseDir: base, runGit: runner })).rejects.toThrow(
      /only these hosts/,
    );
    expect(called).toBe(false);
  });

  it('sweeps clones that were left behind hours ago', async () => {
    const stale = path.join(base, 'stale-clone');
    fs.mkdirSync(stale, { recursive: true });
    const longAgo = new Date(Date.now() - 12 * 60 * 60_000);
    fs.utimesSync(stale, longAgo, longAgo);

    await cloneRepository('https://github.com/owner/repo', { baseDir: base, runGit: writer([]) });

    expect(fs.existsSync(stale)).toBe(false);
  });
});
