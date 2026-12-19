import type { Database, Queryable } from '../db/pool';
import {
  createDecision,
  getDecision,
  listDecisions,
  updateDecisionStatus,
} from '../queries/decisions';
import { getFinding, insertFindings, listFindingsByScan, setFindingVerification } from '../queries/findings';
import {
  claimOutboxEvents,
  countPendingOutbox,
  enqueueOutboxEvent,
  getOutboxEvent,
  markOutboxDead,
  markOutboxDone,
  markOutboxRetry,
} from '../queries/outbox';
import {
  findRepoByGithubId,
  findRepoById,
  listReposForUser,
  roleFor,
  setRepoMember,
  updateRepoConfig,
  upsertRepoFromGithub,
  repoExists,
} from '../queries/repos';
import {
  completeScan,
  createScan,
  failScan,
  getScan,
  listScans,
  markScanRunning,
  supersedeScan,
} from '../queries/scans';
import { getTrends } from '../queries/trends';
import { findUserById, upsertUser } from '../queries/users';
import { createVerification, getVerification, updateVerification } from '../queries/verifications';
import type { Store } from './types';

/** Postgres-backed {@link Store}. Every method delegates to `src/queries/*`. */
export function createPostgresStore(db: Database | Queryable): Store {
  const queryable = db as Queryable;

  return {
    users: {
      upsertFromGithub: (input) => upsertUser(queryable, input),
      findById: (id) => findUserById(queryable, id),
    },
    repos: {
      listForUser: (userId, page) => listReposForUser(queryable, userId, page),
      findById: (repoId) => findRepoById(queryable, repoId),
      findByGithubRepoId: (githubRepoId) => findRepoByGithubId(queryable, githubRepoId),
      upsertFromGithub: (input) => upsertRepoFromGithub(queryable, input),
      updateConfig: (repoId, config) => updateRepoConfig(queryable, repoId, config),
      roleFor: (repoId, userId) => roleFor(queryable, repoId, userId),
      setMember: (repoId, userId, role) => setRepoMember(queryable, repoId, userId, role),
    },
    scans: {
      create: (input) => createScan(queryable, input),
      get: (scanId) => getScan(queryable, scanId),
      list: (page) => listScans(queryable, page),
      markRunning: (scanId) => markScanRunning(queryable, scanId),
      complete: (scanId, result) => completeScan(queryable, scanId, result),
      fail: (scanId, warnings) => failScan(queryable, scanId, warnings),
      markSuperseded: (scanId) => supersedeScan(queryable, scanId),
    },
    findings: {
      insertMany: (scanId, repoId, findings, createdAt) =>
        insertFindings(queryable, scanId, repoId, findings, createdAt),
      listByScan: (scanId) => listFindingsByScan(queryable, scanId),
      get: (findingId) => getFinding(queryable, findingId),
      setVerification: (findingId, patch) => setFindingVerification(queryable, findingId, patch),
    },
    decisions: {
      list: (repoId, status) => listDecisions(queryable, repoId, status),
      create: (repoId, input, decidedBy) => createDecision(queryable, repoId, input, decidedBy),
      get: (decisionId) => getDecision(queryable, decisionId),
      updateStatus: (decisionId, status, driftReason) =>
        updateDecisionStatus(queryable, decisionId, status, driftReason),
    },
    outbox: {
      enqueue: (input) => enqueueOutboxEvent(queryable, input),
      claim: (limit, options) => claimOutboxEvents(queryable, limit, options),
      markDone: (id) => markOutboxDone(queryable, id),
      markRetry: (id, input) => markOutboxRetry(queryable, id, input),
      markDead: (id, input) => markOutboxDead(queryable, id, input),
      countPending: () => countPendingOutbox(queryable),
      get: (id) => getOutboxEvent(queryable, id),
    },
    verifications: {
      create: (input) => createVerification(queryable, input),
      get: (jobId) => getVerification(queryable, jobId),
      update: (jobId, patch) => updateVerification(queryable, jobId, patch),
    },
    trends: {
      get: (repoId, days) => getTrends(queryable, repoId, days),
    },
    async close(): Promise<void> {
      const closable = db as Partial<Database>;
      if (typeof closable.close === 'function') await closable.close();
    },
  };
}

export { repoExists };
