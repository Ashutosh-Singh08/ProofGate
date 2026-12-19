import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { analyze } from '@proofgate/core';
import { createProvider } from '@proofgate/verifier';
import type { Finding, VerificationResult, VerificationStatus } from '@proofgate/types';
import { createLogger } from '../src/logger';
import { createMetrics } from '../src/metrics';
import type { VerifyJobData } from '../src/queues/types';
import { verificationChannel } from '../src/redis/types';
import { createLocalPathRepoSource } from '../src/repo-source/local-path';
import { createMemoryRedisServices } from '../src/stores/memory-redis';
import { createMemoryStore } from '../src/stores/memory';
import { phaseForProgressLine, runVerification } from '../src/workers/sandbox-worker';
import { createFixtureRepo, type FixtureRepo } from './helpers';

const logger = createLogger({ level: 'silent' });

function fakeResult(finding: Finding, status: VerificationStatus): VerificationResult {
  return {
    findingId: finding.id,
    status,
    exploitTestSource: status === 'VERIFIED' ? 'test("exploit", () => {});' : '',
    patchDiff: status === 'VERIFIED' ? '--- a/x\n+++ b/x\n' : '',
    attempts: 2,
    logs: [{ step: 'exploit-before', ok: true, output: 'failed as expected', durationMs: 5 }],
    durationMs: 42,
    summary: `synthetic ${status}`,
  };
}

describe('sandbox worker', () => {
  let fixture: FixtureRepo;

  beforeAll(() => {
    fixture = createFixtureRepo();
  });

  afterAll(() => {
    fixture?.cleanup();
  });

  async function setup() {
    const store = createMemoryStore();
    const redis = createMemoryRedisServices();

    const repo = await store.repos.upsertFromGithub({
      githubRepoId: 900,
      fullName: 'acme/api',
      installationId: 42,
    });

    const scan = await store.scans.create({
      repoId: repo.id,
      prNumber: 5,
      commitSha: fixture.headSha,
      baseSha: fixture.baseSha,
      headRef: 'feature',
      baseRef: 'main',
      triggerType: 'pull_request',
    });

    // Use a finding the engine really produces on the fixture at HEAD, so the
    // verifier's baseline rescan can reproduce it inside the worktree.
    const result = analyze({ rootDir: fixture.rootDir, mode: 'full', cacheDir: null, decisionsPath: null });
    const finding = result.findings.find((item) => item.cwe === 'CWE-89');
    expect(finding).toBeDefined();
    await store.findings.insertMany(scan.id, repo.id, [finding!], scan.createdAt);

    const jobId = crypto.randomUUID();
    await store.verifications.create({ jobId, scanId: scan.id, findingId: finding!.id, repoId: repo.id });

    const job: VerifyJobData = {
      jobId,
      scanId: scan.id,
      findingId: finding!.id,
      repoId: repo.id,
      repoFullName: repo.fullName,
      installationId: 42,
      commitSha: fixture.headSha,
    };

    const deps = {
      store,
      events: redis.events,
      repoSource: createLocalPathRepoSource({ mapping: new Map([['acme/api', fixture.rootDir]]), logger }),
      logger,
      metrics: createMetrics({ collectDefault: false }),
    };

    return { store, redis, repo, scan, job, deps, finding: finding! };
  }

  it('runs the real verifier and reports honestly when no patch can be synthesised', async () => {
    const { store, redis, job, deps, finding } = await setup();

    const outcome = await runVerification({ ...deps, provider: createProvider('disabled') }, job);

    // `createProvider('disabled')` produces no patch, so the loop must report
    // SKIPPED rather than inventing a verification.
    expect(outcome.status).toBe('SKIPPED');
    expect(outcome.summary).toContain('No patch was synthesised');
    expect(outcome.patchDiff).toBe('');
    expect(outcome.durationMs).toBeGreaterThanOrEqual(0);

    const verification = await store.verifications.get(job.jobId);
    // The real worktree sandbox was prepared and the baseline rescan ran.
    expect(verification?.logs.some((log) => log.step === 'prepare' && log.ok)).toBe(true);
    expect(verification?.status).toBe('SKIPPED');
    expect(verification?.attempts).toBe(0);
    expect(verification?.summary).toContain('No patch was synthesised');
    expect(verification?.exploitTest).toBe('');

    const updated = await store.findings.get(finding.id);
    expect(updated?.verificationStatus).toBe('SKIPPED');
    expect(updated?.patchDiff).toBeNull();

    const published = redis.published(verificationChannel(job.jobId));
    expect(published[0]?.phase).toBe('queued');
    expect(published.at(-1)?.phase).toBe('done');
    expect(published.at(-1)?.findingId).toBe(finding.id);
  });

  it('maps every verifier status onto the verification row and the finding', async () => {
    const statuses: VerificationStatus[] = [
      'VERIFIED',
      'TYPE_AND_RESCAN_VERIFIED',
      'REJECTED',
      'FAILED_TO_REPRODUCE',
      'SKIPPED',
      'ERROR',
    ];

    for (const status of statuses) {
      const { store, redis, job, deps, finding } = await setup();

      const outcome = await runVerification({ ...deps, verify: async () => fakeResult(finding, status) }, job);

      expect(outcome.status).toBe(status);
      const verification = await store.verifications.get(job.jobId);
      expect(verification?.status).toBe(status);
      expect(verification?.attempts).toBe(2);
      expect(verification?.logs).toHaveLength(1);
      expect(verification?.summary).toBe(`synthetic ${status}`);

      const updated = await store.findings.get(finding.id);
      expect(updated?.verificationStatus).toBe(status);
      expect(updated?.patchDiff).toBe(status === 'VERIFIED' ? '--- a/x\n+++ b/x\n' : null);

      const published = redis.published(verificationChannel(job.jobId));
      expect(published.at(-1)?.phase).toBe(status === 'ERROR' ? 'error' : 'done');
      expect(published.at(-1)?.message).toContain(status);
    }
  });

  it('publishes the verifier progress lines as the documented phases', async () => {
    const { redis, job, deps, finding } = await setup();

    await runVerification(
      {
        ...deps,
        verify: async (options) => {
          options.onProgress?.('writing the exploit test');
          options.onProgress?.('applying the patch');
          options.onProgress?.('rescan clean');
          return fakeResult(finding, 'VERIFIED');
        },
      },
      job,
    );

    const phases = redis.published(verificationChannel(job.jobId)).map((event) => event.phase);
    expect(phases).toContain('exploit');
    expect(phases).toContain('patch');
    expect(phases).toContain('verify');
    expect(phases.at(-1)).toBe('done');
  });

  it('records a failed verification when the verifier crashes', async () => {
    const { store, redis, job, deps } = await setup();

    await expect(
      runVerification(
        {
          ...deps,
          verify: async () => {
            throw new Error('sandbox exploded');
          },
        },
        job,
      ),
    ).rejects.toThrow('sandbox exploded');

    const verification = await store.verifications.get(job.jobId);
    expect(verification?.status).toBe('failed');
    expect(verification?.summary).toBe('sandbox exploded');

    expect(redis.published(verificationChannel(job.jobId)).at(-1)?.phase).toBe('error');
  });

  it('fails when the finding no longer exists', async () => {
    const { store, redis, job, deps } = await setup();
    await store.findings.insertMany(job.scanId, job.repoId, [], job.scanId);

    await expect(runVerification(deps, job)).rejects.toThrow('does not exist');

    const verification = await store.verifications.get(job.jobId);
    expect(verification?.status).toBe('failed');
    expect(redis.published(verificationChannel(job.jobId)).at(-1)?.phase).toBe('error');
  });

  it('maps progress lines onto phases deterministically', () => {
    expect(phaseForProgressLine('writing the exploit test', 'queued')).toBe('exploit');
    expect(phaseForProgressLine('applying the patch', 'exploit')).toBe('patch');
    expect(phaseForProgressLine('baseline rescan: 3 finding(s)', 'queued')).toBe('verify');
    expect(phaseForProgressLine('attempt 1/3', 'patch')).toBe('patch');
  });
});
