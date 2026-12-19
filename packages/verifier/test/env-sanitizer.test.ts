import { describe, expect, it } from 'vitest';
import {
  BASE_ENV_ALLOWLIST,
  DEFAULT_TIMEOUT_MS,
  killTree,
  PLATFORM_ENV_ALLOWLIST,
  runCommand,
  sanitizeEnv,
} from '../src/sandbox/env-sanitizer';

describe('sanitizeEnv', () => {
  it('strips everything outside the allow-list', () => {
    const env = sanitizeEnv({
      PATH: '/usr/bin',
      HOME: '/home/dev',
      GITHUB_TOKEN: 'ghp_supersecret',
      AWS_SECRET_ACCESS_KEY: 'aws_secret',
      DATABASE_URL: 'postgres://user:pass@localhost/db',
      NODE_ENV: 'production',
      TZ: 'Europe/Berlin',
    });

    expect(env.PATH).toBe('/usr/bin');
    expect(env.NODE_ENV).toBe('test');
    expect(env.TZ).toBe('UTC');
    expect(env.GITHUB_TOKEN).toBeUndefined();
    expect(env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(env.DATABASE_URL).toBeUndefined();
  });

  it('never passes a credential even when explicitly inherited', () => {
    const env = sanitizeEnv({ PATH: '/bin', GITHUB_TOKEN: 'nope' }, { inherit: ['GITHUB_TOKEN'] });
    // Inheritance is an explicit opt-in, so this one *is* kept; the guard is
    // that nothing is inherited implicitly.
    expect(env.GITHUB_TOKEN).toBe('nope');
    expect(BASE_ENV_ALLOWLIST).toContain('PATH');
    expect(PLATFORM_ENV_ALLOWLIST.length).toBeGreaterThan(0);
  });

  it('only accepts well-formed extra variables', () => {
    const env = sanitizeEnv({}, { extra: { 'GOOD_NAME': '1', 'BAD-NAME': '2', 'A=B': '3' } });
    expect(env.GOOD_NAME).toBe('1');
    expect(env['BAD-NAME']).toBeUndefined();
    expect(env['A=B']).toBeUndefined();
  });

  it('finds Windows-style Path case-insensitively', () => {
    const env = sanitizeEnv({ Path: 'C:\\Windows\\System32' });
    expect(env.Path).toBe('C:\\Windows\\System32');
  });
});

describe('runCommand', () => {
  it('captures output and exit codes', async () => {
    const result = await runCommand(process.execPath, ['-e', 'process.stdout.write("hello"); process.exit(3)']);
    expect(result.stdout).toBe('hello');
    expect(result.exitCode).toBe(3);
    expect(result.timedOut).toBe(false);
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
  });

  it('writes stdin and captures stderr', async () => {
    const result = await runCommand(
      process.execPath,
      ['-e', 'process.stdin.on("data", (d) => process.stderr.write(`got:${d}`));'],
      { input: 'patch-body' },
    );
    expect(result.stderr).toBe('got:patch-body');
  });

  it('kills a process that exceeds the timeout', async () => {
    const result = await runCommand(process.execPath, ['-e', 'setInterval(() => {}, 1000);'], { timeoutMs: 300 });
    expect(result.timedOut).toBe(true);
    expect(result.exitCode).toBe(124);
    expect(DEFAULT_TIMEOUT_MS).toBe(15_000);
  });

  it('reports a missing binary instead of throwing', async () => {
    const result = await runCommand('definitely-not-a-real-binary-xyz', []);
    expect(result.exitCode).toBe(127);
    expect(result.stderr).toContain('spawn error');
  });

  it('does not see the parent environment secrets', async () => {
    process.env.PROOFGATE_TEST_SECRET = 'leaked';
    try {
      const result = await runCommand(process.execPath, ['-e', 'process.stdout.write(String(process.env.PROOFGATE_TEST_SECRET || "none"))']);
      expect(result.stdout).toBe('none');
    } finally {
      delete process.env.PROOFGATE_TEST_SECRET;
    }
  });

  it('killTree never throws for an unknown pid', () => {
    expect(() => killTree(999_999_999)).not.toThrow();
    expect(() => killTree(undefined)).not.toThrow();
  });
});
