import { afterEach, describe, expect, it } from 'vitest';
import { createLogger } from '../src/logger';
import { createMetrics } from '../src/metrics';
import { createMemoryStore } from '../src/stores/memory';
import type { OutboxRecord } from '../src/stores/types';
import { backoffMs, createOutboxRelay, relayOnce } from '../src/workers/outbox-relay';
import { GitHubClient, GitHubNotConfiguredError, splitFullName } from '../src/github/client';
import { createGitHubOutboxDispatcher, checkRunConclusion } from '../src/github/dispatch';
import { fakeFetch } from './helpers';

const logger = createLogger({ level: 'silent' });

describe('outbox relay (in-memory store)', () => {
  it('marks a delivered event done', async () => {
    const store = createMemoryStore();
    const delivered: OutboxRecord[] = [];
    const id = await store.outbox.enqueue({ aggregateId: 'scan-1', eventType: 'check_run', payload: { a: 1 } });

    const summary = await relayOnce({
      store,
      logger,
      dispatch: async (event) => {
        delivered.push(event);
      },
    });

    expect(summary).toEqual({ claimed: 1, done: 1, retried: 0, dead: 0 });
    expect(delivered).toHaveLength(1);
    expect(delivered[0]).toMatchObject({ id, status: 'processing', attempts: 0 });

    const stored = await store.outbox.get(id);
    expect(stored?.status).toBe('done');
    expect(stored?.lastError).toBeNull();
  });

  it('retries with exponential backoff and marks the event dead after max attempts', async () => {
    const store = createMemoryStore();
    const id = await store.outbox.enqueue({ aggregateId: 'scan-1', eventType: 'pr_comment', payload: {} });

    const deps = {
      store,
      logger,
      dispatch: async () => {
        throw new Error('github is unreachable');
      },
      maxAttempts: 3,
      baseBackoffMs: 1,
      maxBackoffMs: 10,
      batchSize: 10,
    };

    const first = await relayOnce(deps);
    expect(first).toEqual({ claimed: 1, done: 0, retried: 1, dead: 0 });

    const afterFirst = await store.outbox.get(id);
    expect(afterFirst?.status).toBe('pending');
    expect(afterFirst?.attempts).toBe(1);
    expect(afterFirst?.lastError).toContain('github is unreachable');
    expect(afterFirst?.nextRetryAt).toBeTypeOf('string');

    await new Promise((resolve) => setTimeout(resolve, 15));

    const second = await relayOnce(deps);
    expect(second.retried).toBe(1);
    expect((await store.outbox.get(id))?.attempts).toBe(2);

    await new Promise((resolve) => setTimeout(resolve, 25));

    const third = await relayOnce(deps);
    expect(third).toEqual({ claimed: 1, done: 0, retried: 0, dead: 1 });

    const dead = await store.outbox.get(id);
    expect(dead?.status).toBe('dead');
    expect(dead?.attempts).toBe(3);

    // A dead event is never claimed again.
    const fourth = await relayOnce(deps);
    expect(fourth.claimed).toBe(0);
  });

  it('does not re-deliver an event another relay has already claimed', async () => {
    const store = createMemoryStore();
    await store.outbox.enqueue({ aggregateId: 'scan-1', eventType: 'check_run', payload: {} });

    // Another relay claimed the row and is still delivering it.
    const claimed = await store.outbox.claim(10, { lockTimeoutMs: 60_000 });
    expect(claimed).toHaveLength(1);
    expect(claimed[0]?.status).toBe('processing');

    const delivered: OutboxRecord[] = [];
    const summary = await relayOnce({
      store,
      logger,
      dispatch: async (event) => {
        delivered.push(event);
      },
      lockTimeoutMs: 60_000,
    });

    expect(summary.claimed).toBe(0);
    expect(delivered).toHaveLength(0);
  });

  it('reclaims an event whose lock expired after a relay crash', async () => {
    const store = createMemoryStore();
    await store.outbox.enqueue({ aggregateId: 'scan-1', eventType: 'check_run', payload: {} });

    await store.outbox.claim(10, { lockTimeoutMs: 60_000 });
    const stillClaimed = await store.outbox.get(1);
    expect(stillClaimed?.status).toBe('processing');

    const delivered: OutboxRecord[] = [];
    const summary = await relayOnce({
      store,
      logger,
      dispatch: async (event) => {
        delivered.push(event);
      },
      lockTimeoutMs: -1,
    });

    expect(summary.claimed).toBe(1);
    expect(summary.done).toBe(1);
    expect(delivered).toHaveLength(1);
  });

  it('respects the batch size and reports the pending gauge input', async () => {
    const store = createMemoryStore();
    for (let index = 0; index < 5; index += 1) {
      await store.outbox.enqueue({ aggregateId: `scan-${index}`, eventType: 'check_run', payload: {} });
    }

    const summary = await relayOnce({
      store,
      logger,
      dispatch: async () => undefined,
      batchSize: 2,
      // keep everything else default
    });
    expect(summary.claimed).toBe(2);
    expect(summary.done).toBe(2);
    expect(await store.outbox.countPending()).toBe(3);
  });

  it('drains a queue in a loop without overlapping iterations', async () => {
    const store = createMemoryStore();
    const metrics = createMetrics({ collectDefault: false });
    for (let index = 0; index < 4; index += 1) {
      await store.outbox.enqueue({ aggregateId: `scan-${index}`, eventType: 'check_run', payload: {} });
    }

    let inFlight = 0;
    let overlaps = 0;
    const relay = createOutboxRelay({
      store,
      logger,
      metrics,
      pollMs: 5,
      dispatch: async () => {
        inFlight += 1;
        if (inFlight > 1) overlaps += 1;
        await new Promise((resolve) => setTimeout(resolve, 8));
        inFlight -= 1;
      },
    });

    relay.start();
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline) {
      const ids = await Promise.all([1, 2, 3, 4].map((index) => store.outbox.get(index)));
      if (ids.every((event) => event?.status === 'done')) break;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    await relay.stop();

    expect(await store.outbox.countPending()).toBe(0);
    expect(overlaps).toBe(0);

    const text = await metrics.registry.metrics();
    expect(text).toContain('proofgate_outbox_total');
  });

  it('computes capped exponential backoff', () => {
    expect(backoffMs(1, 1000, 60_000)).toBe(1000);
    expect(backoffMs(2, 1000, 60_000)).toBe(2000);
    expect(backoffMs(3, 1000, 60_000)).toBe(4000);
    expect(backoffMs(10, 1000, 5_000)).toBe(5_000);
  });
});

describe('github outbox dispatcher', () => {
  it('maps gate statuses to check-run conclusions', () => {
    expect(checkRunConclusion('PASS')).toBe('success');
    expect(checkRunConclusion('WARN')).toBe('neutral');
    expect(checkRunConclusion('BLOCK')).toBe('failure');
    expect(checkRunConclusion('ERROR')).toBe('failure');
  });

  it('publishes a check run and an idempotent PR comment through the real client', async () => {
    const calls: Array<{ url: string; method: string; body: unknown }> = [];
    const stub = fakeFetch((url, init) => {
      calls.push({ url, method: init.method ?? 'GET', body: init.body ? JSON.parse(String(init.body)) : undefined });

      if (url.endsWith('/check-runs')) return { body: { id: 555, html_url: 'https://github.com/check/555' } };
      if (url.includes('/issues/7/comments?')) return { body: [{ id: 1, body: 'unrelated comment' }] };
      if (url.includes('/issues/7/comments')) return { body: { id: 77, html_url: 'https://github.com/c/77' } };
      return { status: 404, body: { message: 'unexpected' } };
    });

    const github = new GitHubClient({ token: 'gho_static', fetchImpl: stub.impl });
    const dispatch = createGitHubOutboxDispatcher({ github, logger });

    const store = createMemoryStore();
    const checkRunId = await store.outbox.enqueue({
      aggregateId: 'scan-1',
      eventType: 'check_run',
      payload: {
        scanId: 'scan-1',
        repoFullName: 'acme/api',
        commitSha: 'sha-1',
        gateStatus: 'BLOCK',
        summary: '2 blocking finding(s)',
      },
    });
    const commentId = await store.outbox.enqueue({
      aggregateId: 'acme/api#7',
      eventType: 'pr_comment',
      payload: {
        repoFullName: 'acme/api',
        prNumber: 7,
        marker: '<!-- proofgate:pr-comment -->',
        markdown: '<!-- proofgate:pr-comment -->\n## ProofGate',
      },
    });

    const summary = await relayOnce({ store, logger, dispatch });
    expect(summary.done).toBe(2);

    const checkRun = calls.find((call) => call.url.endsWith('/check-runs'));
    expect(checkRun?.method).toBe('POST');
    expect(checkRun?.body).toMatchObject({
      name: 'ProofGate',
      head_sha: 'sha-1',
      status: 'completed',
      conclusion: 'failure',
      external_id: 'scan-1',
    });

    const comment = calls.find((call) => call.url.endsWith('/issues/7/comments'));
    expect(comment?.method).toBe('POST');

    expect((await store.outbox.get(checkRunId))?.status).toBe('done');
    expect((await store.outbox.get(commentId))?.status).toBe('done');
  });

  it('updates the existing bot comment instead of posting a new one', async () => {
    const methods: string[] = [];
    const stub = fakeFetch((url, init) => {
      methods.push(`${init.method ?? 'GET'} ${url}`);
      if (url.includes('/issues/7/comments?')) {
        return { body: [{ id: 42, body: '<!-- proofgate:pr-comment -->\nold body' }] };
      }
      if (url.includes('/issues/comments/42')) return { body: { id: 42 } };
      return { status: 404, body: {} };
    });

    const github = new GitHubClient({ token: 'gho_static', fetchImpl: stub.impl });
    const dispatch = createGitHubOutboxDispatcher({ github, logger });
    const store = createMemoryStore();

    await store.outbox.enqueue({
      aggregateId: 'acme/api#7',
      eventType: 'pr_comment',
      payload: {
        repoFullName: 'acme/api',
        prNumber: 7,
        marker: '<!-- proofgate:pr-comment -->',
        markdown: '<!-- proofgate:pr-comment -->\nnew body',
      },
    });

    const summary = await relayOnce({ store, logger, dispatch });
    expect(summary.done).toBe(1);
    expect(methods.some((entry) => entry.startsWith('PATCH'))).toBe(true);
    expect(methods.some((entry) => entry.startsWith('POST'))).toBe(false);
  });

  it('never reports success when GitHub is not configured', async () => {
    const store = createMemoryStore();
    await store.outbox.enqueue({
      aggregateId: 'scan-1',
      eventType: 'check_run',
      payload: { scanId: 'scan-1', repoFullName: 'acme/api', commitSha: 'sha', gateStatus: 'PASS' },
    });

    const calls: string[] = [];
    const stub = fakeFetch((url) => {
      calls.push(url);
      return { status: 500, body: {} };
    });

    const github = new GitHubClient({ fetchImpl: stub.impl });
    const dispatch = createGitHubOutboxDispatcher({ github, logger });

    const summary = await relayOnce({ store, logger, dispatch, maxAttempts: 1 });

    expect(summary.dead).toBe(1);
    expect(calls).toHaveLength(0);

    const event = await store.outbox.get(1);
    expect(event?.status).toBe('dead');
    expect(event?.lastError).toContain('GitHub credentials are not configured');
    expect(() => splitFullName('not-a-repo')).toThrow();
    expect(new GitHubNotConfiguredError().name).toBe('GitHubNotConfiguredError');
  });

  it('fails a delivery when GitHub answers with an error status', async () => {
    const stub = fakeFetch(() => ({ status: 422, body: { message: 'Validation Failed' } }));
    const github = new GitHubClient({ token: 'gho_static', fetchImpl: stub.impl });
    const dispatch = createGitHubOutboxDispatcher({ github, logger });
    const store = createMemoryStore();

    await store.outbox.enqueue({
      aggregateId: 'scan-1',
      eventType: 'check_run',
      payload: { scanId: 'scan-1', repoFullName: 'acme/api', commitSha: 'sha', gateStatus: 'PASS' },
    });

    const summary = await relayOnce({ store, logger, dispatch, maxAttempts: 1 });
    expect(summary.dead).toBe(1);
    expect((await store.outbox.get(1))?.lastError).toContain('422');
  });

  it('rejects a malformed outbox payload', async () => {
    const github = new GitHubClient({ token: 'gho_static', fetchImpl: fakeFetch(() => ({ body: {} })).impl });
    const dispatch = createGitHubOutboxDispatcher({ github, logger });
    const store = createMemoryStore();

    await store.outbox.enqueue({ aggregateId: 'scan-1', eventType: 'check_run', payload: { nope: true } });

    const summary = await relayOnce({ store, logger, dispatch, maxAttempts: 1 });
    expect(summary.dead).toBe(1);
    expect((await store.outbox.get(1))?.lastError).toContain('check_run payload');
  });
});
