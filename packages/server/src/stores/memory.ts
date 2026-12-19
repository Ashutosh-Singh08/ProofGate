import type {
  DecisionRecord,
  DriftStatus,
  Finding,
  VerificationStatus,
} from '@proofgate/types';
import { newId } from '../util/ids';
import { compareKeyset, type KeysetCursor } from '../util/cursor';
import type {
  CompleteScanInput,
  CreateScanInput,
  DecisionRow,
  FindingRecord,
  NewDecisionInput,
  OutboxRecord,
  RepoListItem,
  RepoRecord,
  Role,
  ScanPageQuery,
  ScanRecord,
  Store,
  TrendDTO,
  UserRecord,
  VerificationRecord,
} from './types';

/**
 * In-memory {@link Store} with exactly the semantics of the Postgres one
 * (same ordering, same keyset rules, same status transitions). Used by the
 * route/worker tests through `fastify.inject()`.
 */

function nowIso(): string {
  return new Date().toISOString();
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

function percentileCont(sorted: number[], fraction: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0]!;
  const position = fraction * (sorted.length - 1);
  const lower = Math.floor(position);
  const upper = Math.ceil(position);
  if (lower === upper) return sorted[lower]!;
  const weight = position - lower;
  return sorted[lower]! * (1 - weight) + sorted[upper]! * weight;
}

export interface MemoryStore extends Store {
  reset(): void;
}

export function createMemoryStore(): MemoryStore {
  const users = new Map<string, UserRecord>();
  const repos = new Map<string, RepoRecord>();
  const members = new Map<string, Role>(); // `${repoId}:${userId}`
  const scans = new Map<string, ScanRecord>();
  const findingsByScan = new Map<string, FindingRecord[]>(); // scanId -> findings
  const decisions = new Map<string, DecisionRow>();
  const outbox = new Map<number, OutboxRecord>();
  const verifications = new Map<string, VerificationRecord>();
  let nextOutboxId = 1;

  const memberKey = (repoId: string, userId: string): string => `${repoId}:${userId}`;

  function roleFor(repoId: string, userId: string): Role | null {
    return members.get(memberKey(repoId, userId)) ?? null;
  }

  function pageAfter<T extends { id: string; createdAt: string }>(
    rows: T[],
    cursor: KeysetCursor | null,
    limit: number,
  ): { items: T[]; hasMore: boolean } {
    const key = (row: T): KeysetCursor => ({ createdAt: row.createdAt, id: row.id });
    // `compareKeyset` is negative when the left row is newer, so sorting with
    // it ascending yields `(created_at DESC, id DESC)`.
    const ordered = [...rows].sort((a, b) => compareKeyset(key(a), key(b)));
    const after = cursor ? ordered.filter((row) => compareKeyset(key(row), cursor) > 0) : ordered;
    const hasMore = after.length > limit;
    return { items: after.slice(0, limit), hasMore };
  }

  const store: MemoryStore = {
    users: {
      async upsertFromGithub(input) {
        const existing = [...users.values()].find((user) => user.githubId === input.githubId);
        const record: UserRecord = existing
          ? { ...existing, username: input.username, avatarUrl: input.avatarUrl }
          : {
              id: newId(),
              githubId: input.githubId,
              username: input.username,
              avatarUrl: input.avatarUrl,
              createdAt: nowIso(),
            };
        users.set(record.id, record);
        return clone(record);
      },
      async findById(id) {
        const record = users.get(id);
        return record ? clone(record) : null;
      },
    },

    repos: {
      async listForUser(userId, page) {
        const rows: RepoListItem[] = [];
        for (const repo of repos.values()) {
          const role = roleFor(repo.id, userId);
          if (!role) continue;
          const repoScans = [...scans.values()]
            .filter((scan) => scan.repoId === repo.id && scan.status === 'completed')
            .sort((a, b) => compareKeyset({ createdAt: a.createdAt, id: a.id }, { createdAt: b.createdAt, id: b.id }));
          const last = repoScans[0];
          rows.push({
            id: repo.id,
            fullName: repo.fullName,
            role,
            lastScanAt: last ? last.createdAt : null,
            lastGateStatus: last ? last.gateStatus : null,
            createdAt: repo.createdAt,
          });
        }
        return pageAfter(rows, page.cursor, page.limit);
      },
      async findById(repoId) {
        const repo = repos.get(repoId);
        return repo ? clone(repo) : null;
      },
      async findByGithubRepoId(githubRepoId) {
        const repo = [...repos.values()].find((entry) => entry.githubRepoId === githubRepoId);
        return repo ? clone(repo) : null;
      },
      async upsertFromGithub(input) {
        const existing = [...repos.values()].find((entry) => entry.githubRepoId === input.githubRepoId);
        const record: RepoRecord = existing
          ? {
              ...existing,
              fullName: input.fullName,
              defaultBranch: input.defaultBranch ?? existing.defaultBranch,
              isPrivate: input.isPrivate ?? existing.isPrivate,
              installationId: input.installationId ?? existing.installationId,
              updatedAt: nowIso(),
            }
          : {
              id: newId(),
              githubRepoId: input.githubRepoId,
              fullName: input.fullName,
              defaultBranch: input.defaultBranch ?? null,
              isPrivate: input.isPrivate ?? false,
              installationId: input.installationId ?? null,
              config: {} as RepoRecord['config'],
              createdAt: nowIso(),
              updatedAt: nowIso(),
            };
        repos.set(record.id, record);
        return clone(record);
      },
      async updateConfig(repoId, config) {
        const repo = repos.get(repoId);
        if (!repo) return null;
        const updated: RepoRecord = { ...repo, config: clone(config), updatedAt: nowIso() };
        repos.set(repoId, updated);
        return clone(updated);
      },
      roleFor: async (repoId, userId) => roleFor(repoId, userId),
      async setMember(repoId, userId, role) {
        members.set(memberKey(repoId, userId), role);
      },
    },

    scans: {
      async create(input: CreateScanInput) {
        const record: ScanRecord = {
          id: input.id ?? newId(),
          repoId: input.repoId,
          prNumber: input.prNumber ?? null,
          commitSha: input.commitSha,
          baseSha: input.baseSha ?? null,
          headRef: input.headRef ?? null,
          baseRef: input.baseRef ?? null,
          triggerType: input.triggerType,
          status: 'queued',
          gateStatus: 'ERROR',
          gateReason: null,
          mode: null,
          durationMs: null,
          filesTotal: null,
          filesRead: null,
          routesScanned: null,
          countBlock: 0,
          countWarn: 0,
          countPass: 0,
          warnings: [],
          createdAt: input.createdAt ?? nowIso(),
          completedAt: null,
        };
        scans.set(record.id, record);
        return clone(record);
      },
      async get(scanId) {
        const record = scans.get(scanId);
        return record ? clone(record) : null;
      },
      async list(page: ScanPageQuery) {
        const rows = [...scans.values()].filter((scan) => {
          if (page.repoId && scan.repoId !== page.repoId) return false;
          return roleFor(scan.repoId, page.userId) !== null;
        });
        return pageAfter(rows, page.cursor, page.limit);
      },
      async markRunning(scanId) {
        const scan = scans.get(scanId);
        if (scan && (scan.status === 'queued' || scan.status === 'running')) {
          scans.set(scanId, { ...scan, status: 'running' });
        }
      },
      async complete(scanId: string, result: CompleteScanInput) {
        const scan = scans.get(scanId);
        if (!scan) return null;
        const updated: ScanRecord = {
          ...scan,
          status: 'completed',
          gateStatus: result.gateStatus,
          gateReason: result.gateReason,
          mode: result.mode,
          durationMs: result.durationMs,
          filesTotal: result.filesTotal,
          filesRead: result.filesRead,
          routesScanned: result.routesScanned,
          countBlock: result.countBlock,
          countWarn: result.countWarn,
          countPass: result.countPass,
          warnings: [...result.warnings],
          completedAt: nowIso(),
        };
        scans.set(scanId, updated);
        return clone(updated);
      },
      async fail(scanId, warnings) {
        const scan = scans.get(scanId);
        if (!scan) return null;
        const updated: ScanRecord = {
          ...scan,
          status: 'failed',
          gateStatus: 'ERROR',
          gateReason: 'scan failed',
          warnings: [...warnings],
          completedAt: nowIso(),
        };
        scans.set(scanId, updated);
        return clone(updated);
      },
      async markSuperseded(scanId) {
        const scan = scans.get(scanId);
        if (!scan || (scan.status !== 'queued' && scan.status !== 'running')) return false;
        scans.set(scanId, { ...scan, status: 'superseded', completedAt: nowIso() });
        return true;
      },
    },

    findings: {
      async insertMany(scanId, repoId, items: Finding[], createdAt) {
        const list = items.map((finding) => ({
          ...clone(finding),
          scanId,
          repoId,
          verificationStatus: null,
          patchDiff: null,
          createdAt: createdAt ?? nowIso(),
        })) as FindingRecord[];
        findingsByScan.set(scanId, list);
      },
      async listByScan(scanId) {
        const list = findingsByScan.get(scanId) ?? [];
        return clone([...list].sort((a, b) => compareKeyset({ createdAt: a.createdAt, id: a.id }, { createdAt: b.createdAt, id: b.id })));
      },
      async get(findingId) {
        let best: FindingRecord | null = null;
        for (const list of findingsByScan.values()) {
          for (const finding of list) {
            if (finding.id !== findingId) continue;
            if (best === null || finding.createdAt > best.createdAt) best = finding;
          }
        }
        return best ? clone(best) : null;
      },
      async setVerification(findingId, patch: { status: VerificationStatus | null; patchDiff: string | null }) {
        let best: FindingRecord | null = null;
        let bestScanId: string | null = null;
        let bestIndex = -1;
        for (const [scanId, list] of findingsByScan.entries()) {
          list.forEach((finding, index) => {
            if (finding.id !== findingId) return;
            if (best === null || finding.createdAt > best.createdAt) {
              best = finding;
              bestScanId = scanId;
              bestIndex = index;
            }
          });
        }
        if (best === null || bestScanId === null) return null;
        const list = findingsByScan.get(bestScanId)!;
        const updated: FindingRecord = {
          ...(best as FindingRecord),
          verificationStatus: patch.status,
          patchDiff: patch.patchDiff,
        };
        list[bestIndex] = updated;
        return clone(updated);
      },
    },

    decisions: {
      async list(repoId, status?: DriftStatus) {
        const rows = [...decisions.values()].filter(
          (decision) => decision.repoId === repoId && (status === undefined || decision.status === status),
        );
        return clone(
          rows.sort((a, b) =>
            compareKeyset({ createdAt: a.createdAt, id: a.id }, { createdAt: b.createdAt, id: b.id }),
          ),
        );
      },
      async create(repoId, input: NewDecisionInput, decidedBy) {
        const record: DecisionRow = {
          schemaVersion: 1,
          id: newId(),
          repoId,
          ruleCwe: input.ruleCwe,
          filePath: input.filePath,
          symbolName: input.symbolName,
          astHash: input.astHash,
          decisionType: input.decisionType,
          rationale: input.rationale,
          decidedBy,
          createdAt: nowIso(),
          expiresAt: input.expiresAt,
          status: 'active',
        };
        decisions.set(record.id, record);
        return clone(record);
      },
      async get(decisionId) {
        const record = decisions.get(decisionId);
        return record ? clone(record) : null;
      },
      async updateStatus(decisionId, status, driftReason) {
        const record = decisions.get(decisionId);
        if (!record) return null;
        const updated: DecisionRow = {
          ...record,
          status,
          ...(driftReason === undefined || driftReason === null ? {} : { driftReason }),
        };
        decisions.set(decisionId, updated);
        return clone(updated);
      },
    },

    outbox: {
      async enqueue(input) {
        const id = nextOutboxId;
        nextOutboxId += 1;
        outbox.set(id, {
          id,
          aggregateId: input.aggregateId,
          eventType: input.eventType,
          payload: clone(input.payload),
          status: 'pending',
          attempts: 0,
          nextRetryAt: nowIso(),
          lastError: null,
          createdAt: nowIso(),
        });
        return id;
      },
      async claim(limit, options) {
        const now = Date.now();
        const lockTimeoutMs = options?.lockTimeoutMs ?? 60_000;
        const due = [...outbox.values()]
          .filter((event) => {
            if (event.status === 'pending') return new Date(event.nextRetryAt).getTime() <= now;
            if (event.status === 'processing') {
              // The memory store has no `updated_at`; `nextRetryAt` is set when
              // the relay claims a row, so it doubles as the lock timestamp.
              return new Date(event.nextRetryAt).getTime() + lockTimeoutMs <= now;
            }
            return false;
          })
          .sort((a, b) =>
            a.nextRetryAt === b.nextRetryAt ? a.id - b.id : a.nextRetryAt < b.nextRetryAt ? -1 : 1,
          )
          .slice(0, limit);

        const claimed = due.map((event) => {
          const updated: OutboxRecord = { ...event, status: 'processing', nextRetryAt: nowIso() };
          outbox.set(updated.id, updated);
          return clone(updated);
        });
        return claimed;
      },
      async markDone(id) {
        const event = outbox.get(id);
        if (event) outbox.set(id, { ...event, status: 'done', lastError: null });
      },
      async markRetry(id, input) {
        const event = outbox.get(id);
        if (!event) return;
        outbox.set(id, {
          ...event,
          status: 'pending',
          attempts: input.attempts,
          lastError: input.error,
          nextRetryAt: input.nextRetryAt,
        });
      },
      async markDead(id, input) {
        const event = outbox.get(id);
        if (!event) return;
        outbox.set(id, { ...event, status: 'dead', attempts: input.attempts, lastError: input.error });
      },
      async countPending() {
        return [...outbox.values()].filter((event) => event.status === 'pending').length;
      },
      async get(id) {
        const event = outbox.get(id);
        return event ? clone(event) : null;
      },
    },

    verifications: {
      async create(input) {
        const record: VerificationRecord = {
          jobId: input.jobId,
          scanId: input.scanId,
          findingId: input.findingId,
          repoId: input.repoId,
          status: 'queued',
          attempts: 0,
          summary: null,
          patchDiff: null,
          exploitTest: null,
          logs: [],
          createdAt: nowIso(),
          updatedAt: nowIso(),
        };
        verifications.set(record.jobId, record);
        return clone(record);
      },
      async get(jobId) {
        const record = verifications.get(jobId);
        return record ? clone(record) : null;
      },
      async update(jobId, patch) {
        const record = verifications.get(jobId);
        if (!record) return null;
        const updated: VerificationRecord = {
          ...record,
          ...(patch.status === undefined ? {} : { status: patch.status }),
          ...(patch.attempts === undefined ? {} : { attempts: patch.attempts }),
          ...(patch.summary === undefined ? {} : { summary: patch.summary }),
          ...(patch.patchDiff === undefined ? {} : { patchDiff: patch.patchDiff }),
          ...(patch.exploitTest === undefined ? {} : { exploitTest: patch.exploitTest }),
          ...(patch.logs === undefined ? {} : { logs: clone(patch.logs) }),
          updatedAt: nowIso(),
        };
        verifications.set(jobId, updated);
        return clone(updated);
      },
    },

    trends: {
      async get(repoId: string, days: number): Promise<TrendDTO> {
        const since = Date.now() - days * 24 * 60 * 60 * 1000;
        const repoScans = [...scans.values()].filter(
          (scan) => scan.repoId === repoId && scan.status === 'completed' && new Date(scan.createdAt).getTime() >= since,
        );

        const perDay = new Map<string, { block: number; warn: number; pass: number }>();
        for (const scan of repoScans) {
          const day = scan.createdAt.slice(0, 10);
          const bucket = perDay.get(day) ?? { block: 0, warn: 0, pass: 0 };
          if (scan.gateStatus === 'BLOCK') bucket.block += 1;
          else if (scan.gateStatus === 'WARN') bucket.warn += 1;
          else if (scan.gateStatus === 'PASS') bucket.pass += 1;
          perDay.set(day, bucket);
        }

        const durations = repoScans
          .map((scan) => scan.durationMs)
          .filter((value): value is number => typeof value === 'number')
          .sort((a, b) => a - b);

        const repoFindings: FindingRecord[] = [];
        for (const list of findingsByScan.values()) {
          for (const finding of list) {
            if (finding.repoId === repoId && new Date(finding.createdAt).getTime() >= since) {
              repoFindings.push(finding);
            }
          }
        }

        const cweCounts = new Map<string, number>();
        for (const finding of repoFindings) {
          cweCounts.set(finding.cwe, (cweCounts.get(finding.cwe) ?? 0) + 1);
        }

        const verified = repoFindings.filter((finding) => finding.verificationStatus === 'VERIFIED').length;
        const typeAndRescan = repoFindings.filter(
          (finding) => finding.verificationStatus === 'TYPE_AND_RESCAN_VERIFIED',
        ).length;
        const rejected = repoFindings.filter((finding) => finding.verificationStatus === 'REJECTED').length;
        const failedToReproduce = repoFindings.filter(
          (finding) => finding.verificationStatus === 'FAILED_TO_REPRODUCE',
        ).length;
        const total = repoFindings.filter((finding) => finding.verificationStatus !== null).length;

        return {
          scansPerDay: [...perDay.entries()]
            .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
            .map(([day, counts]) => ({ day, ...counts })),
          latency: {
            p50: Math.round(percentileCont(durations, 0.5) * 100) / 100,
            p95: Math.round(percentileCont(durations, 0.95) * 100) / 100,
            count: durations.length,
          },
          cweDistribution: [...cweCounts.entries()]
            .sort((a, b) => (b[1] === a[1] ? a[0].localeCompare(b[0]) : b[1] - a[1]))
            .slice(0, 20)
            .map(([cwe, count]) => ({ cwe, count })),
          verification: {
            verified,
            typeAndRescan,
            rejected,
            failedToReproduce,
            passRate: total === 0 ? 0 : Number(((verified + typeAndRescan) / total).toFixed(4)),
          },
        };
      },
    },

    async close(): Promise<void> {
      /* nothing to release */
    },

    reset(): void {
      users.clear();
      repos.clear();
      members.clear();
      scans.clear();
      findingsByScan.clear();
      decisions.clear();
      outbox.clear();
      verifications.clear();
      nextOutboxId = 1;
    },
  };

  return store;
}

export type { DecisionRecord };
