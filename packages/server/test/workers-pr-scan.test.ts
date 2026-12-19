import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createLogger } from '../src/logger';
import { createMetrics } from '../src/metrics';
import { createLocalPathRepoSource } from '../src/repo-source/local-path';
import type { RepoSource } from '../src/repo-source/types';
import { createMemoryQueues } from '../src/stores/memory-queue';
import { createMemoryRedisServices } from '../src/stores/memory-redis';
import { createMemoryStore } from '../src/stores/memory';
import { dedupKey, scanChannel } from '../src/redis/types';
import type { ScanJobData } from '../src/queues/types';
import { runPrScan } from '../src/workers/pr-scan-worker';
import { createFixtureRepo, type FixtureRepo } from './helpers';

const logger = createLogger({ level: 'silent' });

describe('pr-scan worker (local-path repository)', () => {
  let fixture: FixtureRepo;

  beforeAll(() => {
    fixture = createFixtureRepo();
  });

  afterAll(() => {
    fixture?.cleanup();
  });

  async function setup(options: { repoSource?: RepoSource } = {}) {
    const store = createMemoryStore();
    const redis = createMemoryRedisServices();
    const metrics = createMetrics({ collectDefault: false });
    const queues = createMemoryQueues();

    const repo = await store.repos.upsertFromGithub({
      githubRepoId: 500,
      fullName: 'acme/api',
      installationId: 42,
    });

    const scan = await store.scans.create({
      repoId: repo.id,
      prNumber: 7,
      commitSha: fixture.headSha,
      baseSha: fixture.baseSha,
      headRef: 'feature/orders',
      baseRef: 'main',
      triggerType: 'pull_request',
    });

    const job: ScanJobData = {
      scanId: scan.id,
      repoId: repo.id,
      repoFullName: repo.fullName,
      installationId: 42,
      prNumber: 7,
      commitSha: fixture.headSha,
      baseSha: fixture.baseSha,
      headRef: 'feature/orders',
      baseRef: 'main',
      triggerType: 'pull_request',
    };

    const deps = {
      store,
      events: redis.events,
      repoSource:
        options.repoSource ??
        createLocalPathRepoSource({ mapping: new Map([['acme/api', fixture.rootDir]]), logger }),
      logger,
      metrics,
      dedup: redis.dedup,
    };

    return { store, redis, metrics, queues, repo, scan, job, deps };
  }

  it('analyses the real PR range and persists the scan, the findings and the outbox events', async () => {
    const { store, redis, deps, scan, repo } = await setup();

    await redis.dedup.reserve(dedupKey(repo.id, 7), { jobId: scan.id, commitSha: scan.commitSha, scanId: scan.id }, 60_000);

    const outcome = await runPrScan(deps, job_of(scan.id, repo.id, fixture));

    expect(outcome.scanId).toBe(scan.id);
    expect(outcome.mode).toBe('range');
    expect(outcome.gateStatus).toBe('BLOCK');
    expect(outcome.findings).toBeGreaterThan(0);

    const stored = await store.scans.get(scan.id);
    expect(stored?.status).toBe('completed');
    expect(stored?.gateStatus).toBe('BLOCK');
    expect(stored?.mode).toBe('range');
    expect(stored?.countBlock).toBeGreaterThan(0);
    expect(stored?.durationMs).toBeGreaterThan(0);
    expect(stored?.filesRead).toBeGreaterThan(0);
    expect(stored?.completedAt).toBeTypeOf('string');

    const findings = await store.findings.listByScan(scan.id);
    expect(findings.length).toBe(outcome.findings);
    expect(findings.some((finding) => finding.cwe === 'CWE-89' && finding.filePath === 'src/orders.js')).toBe(true);
    for (const finding of findings) {
      expect(finding.scanId).toBe(scan.id);
      expect(finding.repoId).toBe(repo.id);
      expect(finding.verificationStatus).toBeNull();
    }

    // check_run + pr_comment are queued for the outbox relay.
    const events = await Promise.all(outcome.outboxEventIds.map((id) => store.outbox.get(id)));
    const types = events.map((event) => event?.eventType).sort();
    expect(types).toEqual(['check_run', 'pr_comment']);

    const comment = events.find((event) => event?.eventType === 'pr_comment');
    expect((comment?.payload as { markdown: string }).markdown).toContain('<!-- proofgate:pr-comment -->');
    expect((comment?.payload as { prNumber: number }).prNumber).toBe(7);

    const checkRun = events.find((event) => event?.eventType === 'check_run');
    expect((checkRun?.payload as { gateStatus: string }).gateStatus).toBe('BLOCK');
    expect((checkRun?.payload as { commitSha: string }).commitSha).toBe(fixture.headSha);

    // SSE progress was published and ended on `done`.
    const published = redis.published(scanChannel(scan.id));
    expect(published.map((event) => event.phase)).toContain('scanning');
    expect(published.at(-1)?.phase).toBe('done');

    // The dedup slot owned by this scan was released.
    const reserved = await redis.dedup.reserve(dedupKey(repo.id, 7), { jobId: 'other', commitSha: 'other-sha', scanId: 'other' }, 1000);
    expect(reserved.status).toBe('fresh');

    const metrics = await deps.metrics.registry.metrics();
    expect(metrics).toContain('proofgate_scans_total');
    expect(metrics).toContain('gate_status="BLOCK"');
  });

  it('suspends a decision whose structure no longer matches and syncs it back', async () => {
    const { store, deps, scan, repo } = await setup();

    // Learn the identity the engine assigns to the vulnerable route.
    await runPrScan(deps, job_of(scan.id, repo.id, fixture));
    const findings = await store.findings.listByScan(scan.id);
    const sqli = findings.find((finding) => finding.cwe === 'CWE-89' && finding.filePath === 'src/orders.js');
    expect(sqli).toBeDefined();

    // A decision for the very same location but a stale AST hash: the engine
    // must report drift and the server must persist the suspension.
    const decision = await store.decisions.create(
      repo.id,
      {
        ruleCwe: sqli!.cwe,
        filePath: sqli!.filePath,
        symbolName: sqli!.symbolName,
        astHash: '0'.repeat(64),
        decisionType: 'accepted_risk',
        rationale: 'reviewed before the route was rewritten',
        expiresAt: null,
      },
      'reviewer',
    );
    expect(decision.status).toBe('active');

    const second = await store.scans.create({
      repoId: repo.id,
      prNumber: 8,
      commitSha: fixture.headSha,
      baseSha: fixture.baseSha,
      headRef: 'feature/orders',
      baseRef: 'main',
      triggerType: 'pull_request',
    });

    const outcome = await runPrScan(deps, job_of(second.id, repo.id, fixture));
    expect(outcome.findings).toBeGreaterThan(0);

    const after = await store.decisions.get(decision.id);
    expect(after?.status).toBe('suspended_drift');
    expect(after?.driftReason).toContain('code structure changed');

    // The drifted decision no longer suppresses anything: the finding is BLOCK
    // again and carries the decision id for audit.
    const resurfaced = (await store.findings.listByScan(second.id)).find((finding) => finding.id === sqli!.id);
    expect(resurfaced?.gateAction).toBe('BLOCK');
    expect(resurfaced?.decisionId).toBe(decision.id);
  });

  it('marks the scan failed and publishes an error event when the source cannot be materialised', async () => {
    const failing: RepoSource = {
      kind: 'local-path',
      async materialize() {
        throw new Error('no local checkout configured for acme/api');
      },
    };
    const { store, redis, deps, scan, repo } = await setup({ repoSource: failing });

    await expect(runPrScan(deps, job_of(scan.id, repo.id, fixture))).rejects.toThrow('no local checkout');

    const stored = await store.scans.get(scan.id);
    expect(stored?.status).toBe('failed');
    expect(stored?.gateStatus).toBe('ERROR');
    expect(stored?.warnings.join(' ')).toContain('no local checkout');

    const published = redis.published(scanChannel(scan.id));
    expect(published.at(-1)?.phase).toBe('error');
  });

  it('does not analyse a scan that was superseded before it started', async () => {
    const { store, redis, deps, scan, repo } = await setup();
    await store.scans.markSuperseded(scan.id);

    const outcome = await runPrScan(deps, job_of(scan.id, repo.id, fixture));

    expect(outcome.findings).toBe(0);
    expect(outcome.outboxEventIds).toHaveLength(0);
    const stored = await store.scans.get(scan.id);
    expect(stored?.status).toBe('superseded');
    expect(redis.published(scanChannel(scan.id)).at(-1)?.phase).toBe('done');
  });
});

function job_of(scanId: string, repoId: string, fixture: FixtureRepo): ScanJobData {
  return {
    scanId,
    repoId,
    repoFullName: 'acme/api',
    installationId: 42,
    prNumber: 7,
    commitSha: fixture.headSha,
    baseSha: fixture.baseSha,
    headRef: 'feature/orders',
    baseRef: 'main',
    triggerType: 'pull_request',
  };
}
