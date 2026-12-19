import { describe, expect, it } from 'vitest';
import {
  validateAttackPathStep,
  validateBenchmarkCard,
  validateContextItem,
  validateDecisionRecord,
  validateFinding,
  validateRepoSummary,
  validateScanSummary,
  validateTrends,
  validateVerificationJob,
} from '../src/lib/demo-schema';
import {
  DEMO_REPO_ID,
  benchmarkCards,
  demoDecisions,
  demoFindingSample,
  demoScanDetail,
  demoScans,
  demoTrends,
  demoVerification,
  demoVerifications,
} from '../src/lib/demo';

import reposJson from '../src/demo/repos.json';
import scansJson from '../src/demo/scans.json';
import scanFindingsJson from '../src/demo/scan-findings.json';
import decisionsJson from '../src/demo/decisions.json';
import verificationsJson from '../src/demo/verifications.json';
import findingSampleJson from '../src/demo/finding-sample.json';
import benchmarksJson from '../src/data/benchmarks.json';

const scanFindings = scanFindingsJson as unknown as Record<
  string,
  { findings: unknown[]; warnings: string[] }
>;

describe('committed demo fixtures parse', () => {
  it('repos.json is a valid repository list', () => {
    expect(Array.isArray(reposJson.items)).toBe(true);
    expect(reposJson.items.length).toBeGreaterThan(0);
    reposJson.items.forEach((repo, index) => {
      expect(validateRepoSummary(repo, `repos[${index}]`)).toEqual([]);
    });
  });

  it('scans.json contains valid ScanSummary records with unique ids', () => {
    const scans = scansJson as unknown as unknown[];
    expect(scans.length).toBeGreaterThan(0);
    scans.forEach((scan, index) => {
      expect(validateScanSummary(scan, `scans[${index}]`)).toEqual([]);
    });
    const ids = scans.map((scan) => (scan as { id: string }).id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('every scan has findings that satisfy the frozen Finding contract', () => {
    for (const scan of scansJson as unknown as { id: string }[]) {
      const entry = scanFindings[scan.id];
      expect(entry, `missing findings for ${scan.id}`).toBeDefined();
      expect(Array.isArray(entry.findings)).toBe(true);
      entry.findings.forEach((finding, index) => {
        expect(validateFinding(finding, `${scan.id}.findings[${index}]`)).toEqual([]);
      });
    }
  });

  it('the sample finding has the fields the homepage explorer renders', () => {
    expect(validateFinding(findingSampleJson, 'finding-sample')).toEqual([]);
    const finding = demoFindingSample();
    expect(finding.attackPath.length).toBeGreaterThanOrEqual(3);
    const kinds = finding.attackPath.map((step) => step.kind);
    expect(kinds[0]).toBe('route');
    expect(kinds[kinds.length - 1]).toBe('sink');
    for (const step of finding.attackPath) {
      expect(validateAttackPathStep(step, 'step')).toEqual([]);
      expect(step.label.length).toBeGreaterThan(0);
      expect(step.detail.length).toBeGreaterThan(0);
    }
    expect(finding.contextTrace.length).toBeGreaterThan(0);
    for (const item of finding.contextTrace) {
      expect(validateContextItem(item, 'context')).toEqual([]);
    }
    expect(finding.evidence.length).toBeGreaterThan(0);
    expect(finding.remediation.length).toBeGreaterThan(0);
  });

  it('at least one scan has an attack path with a guard or call chain step', () => {
    const allFindings = Object.values(scanFindings).flatMap((entry) => entry.findings);
    const hasChain = allFindings.some((raw) => {
      const path = (raw as { attackPath: { kind: string }[] }).attackPath;
      return path.some((step) => step.kind === 'call' || step.kind === 'guard');
    });
    expect(hasChain).toBe(true);
  });

  it('decisions.json covers the states the memory tab renders', () => {
    const items = decisionsJson.items as unknown as unknown[];
    expect(items.length).toBeGreaterThan(0);
    items.forEach((decision, index) => {
      expect(validateDecisionRecord(decision, `decisions[${index}]`)).toEqual([]);
    });

    const statuses = new Set((items as { status: string }[]).map((decision) => decision.status));
    expect(statuses.has('suspended_drift')).toBe(true);
    expect(statuses.has('active')).toBe(true);
    expect(statuses.has('revoked')).toBe(true);

    const drift = (items as { status: string; driftReason?: string; rationale: string }[]).find(
      (decision) => decision.status === 'suspended_drift',
    );
    expect(drift?.driftReason).toBeTruthy();
    for (const decision of items as { rationale: string }[]) {
      expect(decision.rationale.trim().length).toBeGreaterThan(0);
    }
  });

  it('verifications.json contains a job with step logs and a patch diff', () => {
    const jobs = verificationsJson as unknown as unknown[];
    expect(jobs.length).toBeGreaterThan(0);
    jobs.forEach((job, index) => {
      expect(validateVerificationJob(job, `verifications[${index}]`)).toEqual([]);
    });

    const withLogs = (jobs as { logs: unknown[]; patchDiff?: string }[]).find(
      (job) => job.logs.length > 0 && Boolean(job.patchDiff),
    );
    expect(withLogs).toBeDefined();
    expect(withLogs?.patchDiff).toContain('--- a/');
  });
});

describe('benchmark cards', () => {
  it('every card parses and names its source', () => {
    const data = benchmarkCards();
    expect(data.source).toBe('docs/STATUS.md');
    data.cards.forEach((card, index) => {
      expect(validateBenchmarkCard(card, `cards[${index}]`)).toEqual([]);
    });
  });

  it('has measured cards and honest "not measured" cards', () => {
    const cards = benchmarksJson.cards as { measured: boolean; value: string }[];
    expect(cards.some((card) => card.measured)).toBe(true);
    const unmeasured = cards.filter((card) => !card.measured);
    expect(unmeasured.length).toBeGreaterThan(0);
    for (const card of unmeasured) {
      expect(card.value).toBe('not measured');
    }
  });
});

describe('demo data source answers the API contract', () => {
  it('paginates scans with an opaque keyset cursor', () => {
    const first = demoScans({ repoId: DEMO_REPO_ID, limit: 2 });
    expect(first.items).toHaveLength(2);
    expect(typeof first.nextCursor).toBe('string');

    const second = demoScans({ repoId: DEMO_REPO_ID, limit: 2, cursor: first.nextCursor ?? undefined });
    expect(second.items).toHaveLength(1);
    expect(second.nextCursor).toBeNull();

    const ids = [...first.items, ...second.items].map((scan) => scan.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('returns a scan detail for every sample scan and null for an unknown id', () => {
    for (const scan of scansJson as unknown as { id: string }[]) {
      const detail = demoScanDetail(scan.id);
      expect(detail?.scan.id).toBe(scan.id);
      expect(Array.isArray(detail?.findings)).toBe(true);
    }
    expect(demoScanDetail('does-not-exist')).toBeNull();
  });

  it('filters decisions by drift status', () => {
    const all = demoDecisions(DEMO_REPO_ID).items;
    const drift = demoDecisions(DEMO_REPO_ID, 'suspended_drift').items;
    expect(drift.length).toBeGreaterThan(0);
    expect(drift.every((decision) => decision.status === 'suspended_drift')).toBe(true);
    expect(drift.length).toBeLessThan(all.length);
    expect(demoDecisions('not-a-repo').items).toEqual([]);
  });

  it('returns sample verification jobs by id', () => {
    expect(demoVerifications().length).toBeGreaterThan(0);
    expect(demoVerification(demoVerifications()[0].jobId)).not.toBeNull();
    expect(demoVerification('nope')).toBeNull();
  });

  it('aggregates trends from the sample scans', () => {
    const trends = demoTrends({ repoId: DEMO_REPO_ID, days: 30 });
    expect(validateTrends(trends, 'demoTrends')).toEqual([]);
    expect(trends.scansPerDay.length).toBeGreaterThan(0);
    expect(trends.latency.count).toBeGreaterThan(0);
    expect(trends.cweDistribution.length).toBeGreaterThan(0);
  });
});
