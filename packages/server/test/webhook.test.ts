import { afterEach, describe, expect, it } from 'vitest';
import { createTestServer, pullRequestPayload, waitFor, webhookDelivery, type TestContext } from './helpers';
import { signWebhookPayload } from '../src/webhooks';

const SECRET = 'test-webhook-secret';

describe('POST /webhooks/github', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  it('accepts a correctly signed pull_request delivery and enqueues after responding', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: SECRET } });
    const delivery = webhookDelivery(SECRET, pullRequestPayload());

    const response = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: delivery.headers,
      payload: delivery.body,
    });

    expect(response.statusCode).toBe(202);
    const body = response.json();
    expect(body.accepted).toBe(true);
    expect(body.scanId).toBeTypeOf('string');

    // 202 was sent before the scan job was enqueued.
    expect(ctx.queues.scanJobs).toHaveLength(0);
    await waitFor(() => ctx.queues.scanJobs.length === 1);

    expect(ctx.queues.scanJobs[0]).toMatchObject({
      scanId: body.scanId,
      repoFullName: 'acme/api',
      installationId: 99,
      prNumber: 7,
      commitSha: 'head-sha-1',
      baseSha: 'base-sha-1',
      headRef: 'feature/login',
      baseRef: 'main',
      triggerType: 'pull_request',
    });

    const scan = await ctx.store.scans.get(body.scanId);
    expect(scan?.status).toBe('queued');
    expect(scan?.triggerType).toBe('pull_request');

    const repo = await ctx.store.repos.findByGithubRepoId(1234);
    expect(repo?.fullName).toBe('acme/api');
    expect(repo?.installationId).toBe(99);
  });

  it('rejects a bad signature with 401 and enqueues nothing', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: SECRET } });
    const delivery = webhookDelivery(SECRET, pullRequestPayload());

    const response = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: { ...delivery.headers, 'x-hub-signature-256': `sha256=${'0'.repeat(64)}` },
      payload: delivery.body,
    });

    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: { code: 'unauthorized', message: 'invalid webhook signature' } });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(ctx.queues.scanJobs).toHaveLength(0);
    expect(await ctx.store.repos.findByGithubRepoId(1234)).toBeNull();
  });

  it('rejects a missing signature and a signature computed over another body', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: SECRET } });
    const delivery = webhookDelivery(SECRET, pullRequestPayload());
    const { 'x-hub-signature-256': _signature, ...withoutSignature } = delivery.headers;
    void _signature;

    const missing = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: withoutSignature,
      payload: delivery.body,
    });
    expect(missing.statusCode).toBe(401);

    const tamperedBody = JSON.stringify(pullRequestPayload({ action: 'synchronize' }));
    const tampered = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: delivery.headers,
      payload: tamperedBody,
    });
    expect(tampered.statusCode).toBe(401);

    const wrongScheme = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: { ...delivery.headers, 'x-hub-signature-256': signWebhookPayload('other-secret', Buffer.from(delivery.body)) },
      payload: delivery.body,
    });
    expect(wrongScheme.statusCode).toBe(401);

    expect(ctx.queues.scanJobs).toHaveLength(0);
  });

  it('refuses everything when no webhook secret is configured', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: undefined } });
    const delivery = webhookDelivery(SECRET, pullRequestPayload());

    const response = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: delivery.headers,
      payload: delivery.body,
    });

    expect(response.statusCode).toBe(401);
    expect(response.json().error.message).toContain('webhook secret is not configured');
    expect(ctx.queues.scanJobs).toHaveLength(0);
  });

  it('deduplicates a repeated delivery of the same commit', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: SECRET } });
    const payload = pullRequestPayload();

    const first = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: webhookDelivery(SECRET, payload).headers,
      payload: JSON.stringify(payload),
    });
    expect(first.statusCode).toBe(202);
    const scanId = first.json().scanId as string;
    await waitFor(() => ctx.queues.scanJobs.length === 1);

    const second = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: webhookDelivery(SECRET, payload, { 'x-github-delivery': 'second' }).headers,
      payload: JSON.stringify(payload),
    });

    expect(second.statusCode).toBe(202);
    expect(second.json()).toEqual({ accepted: true, scanId, deduplicated: true });

    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(ctx.queues.scanJobs).toHaveLength(1);

    // Exactly one scan row exists for the repository.
    expect(await countScans(ctx)).toBe(1);
  });

  it('supersedes the queued job when a newer commit arrives', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: SECRET } });
    const first = pullRequestPayload();

    const firstResponse = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: webhookDelivery(SECRET, first).headers,
      payload: JSON.stringify(first),
    });
    const firstScanId = firstResponse.json().scanId as string;
    await waitFor(() => ctx.queues.scanJobs.length === 1);

    const second = pullRequestPayload({
      action: 'synchronize',
      pull_request: {
        number: 7,
        head: { sha: 'head-sha-2', ref: 'feature/login' },
        base: { sha: 'base-sha-1', ref: 'main' },
        state: 'open',
      },
    });

    const secondResponse = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: webhookDelivery(SECRET, second).headers,
      payload: JSON.stringify(second),
    });

    expect(secondResponse.statusCode).toBe(202);
    const body = secondResponse.json();
    expect(body.accepted).toBe(true);
    expect(body.supersededScanId).toBe(firstScanId);
    expect(body.scanId).not.toBe(firstScanId);

    await waitFor(() => ctx.queues.scanJobs.some((job) => job.scanId === body.scanId));

    const superseded = await ctx.store.scans.get(firstScanId);
    expect(superseded?.status).toBe('superseded');
    expect(ctx.queues.removedScanJobs).toContain(firstScanId);

    const queued = ctx.queues.scanJobs.filter((job) => job.scanId === firstScanId);
    expect(queued).toHaveLength(0);
  });

  it('rate limits per repository and answers 429 with Retry-After', async () => {
    ctx = await createTestServer({
      env: { GITHUB_WEBHOOK_SECRET: SECRET, RATE_LIMIT_MAX: '2', RATE_LIMIT_WINDOW_MS: '60000' },
    });

    const send = (index: number) => {
      const payload = pullRequestPayload({
        pull_request: {
          number: 7,
          head: { sha: `head-sha-${index}`, ref: 'feature/login' },
          base: { sha: 'base-sha-1', ref: 'main' },
          state: 'open',
        },
      });
      return ctx.app.inject({
        method: 'POST',
        url: '/webhooks/github',
        headers: webhookDelivery(SECRET, payload).headers,
        payload: JSON.stringify(payload),
      });
    };

    expect((await send(1)).statusCode).toBe(202);
    expect((await send(2)).statusCode).toBe(202);

    const limited = await send(3);
    expect(limited.statusCode).toBe(429);
    expect(limited.json().error.code).toBe('rate_limited');
    expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
  });

  it('ignores events that do not start a scan', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: SECRET } });
    const body = JSON.stringify({ zen: 'Design for failure.' });
    const signature = signWebhookPayload(SECRET, Buffer.from(body));

    const ping = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: {
        'content-type': 'application/json',
        'x-github-event': 'ping',
        'x-hub-signature-256': signature,
      },
      payload: body,
    });
    expect(ping.statusCode).toBe(202);
    expect(ping.json()).toEqual({ accepted: false, scanId: null, ignored: true, event: 'ping' });

    const closed = pullRequestPayload({ action: 'closed' });
    const closedResponse = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: webhookDelivery(SECRET, closed).headers,
      payload: JSON.stringify(closed),
    });
    expect(closedResponse.statusCode).toBe(202);
    expect(closedResponse.json().ignored).toBe(true);

    expect(ctx.queues.scanJobs).toHaveLength(0);
  });

  it('rejects a malformed body and an invalid payload schema', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: SECRET } });

    const malformedBody = '{not json';
    const malformed = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: {
        'content-type': 'application/json',
        'x-github-event': 'pull_request',
        'x-hub-signature-256': signWebhookPayload(SECRET, Buffer.from(malformedBody)),
      },
      payload: malformedBody,
    });
    expect(malformed.statusCode).toBe(400);
    expect(malformed.json().error.code).toBe('validation');

    const badPayload = JSON.stringify({ action: 'opened', repository: { id: 1 } });
    const badSchema = await ctx.app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: {
        'content-type': 'application/json',
        'x-github-event': 'pull_request',
        'x-hub-signature-256': signWebhookPayload(SECRET, Buffer.from(badPayload)),
      },
      payload: badPayload,
    });
    expect(badSchema.statusCode).toBe(400);

    expect(ctx.queues.scanJobs).toHaveLength(0);
  });
});

async function countScans(ctx: TestContext): Promise<number> {
  const repo = await ctx.store.repos.findByGithubRepoId(1234);
  if (!repo) return 0;
  const user = await ctx.store.users.upsertFromGithub({ githubId: 1, username: 'counter', avatarUrl: null });
  await ctx.store.repos.setMember(repo.id, user.id, 'admin');
  const page = await ctx.store.scans.list({ repoId: repo.id, userId: user.id, limit: 100, cursor: null });
  return page.items.length;
}
