import { afterEach, describe, expect, it } from 'vitest';
import { createTestServer, type TestContext } from './helpers';

describe('health and metrics', () => {
  let ctx: TestContext;

  afterEach(async () => {
    await ctx?.close();
  });

  it('reports db/redis state and the version, always with 200', async () => {
    ctx = await createTestServer({
      env: { GITHUB_WEBHOOK_SECRET: 'secret' },
    });

    const response = await ctx.app.inject({ method: 'GET', url: '/api/health' });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ ok: true, db: 'up', redis: 'up', version: '0.1.0' });
  });

  it('still answers 200 when the dependencies are down', async () => {
    ctx = await createTestServer({
      env: { GITHUB_WEBHOOK_SECRET: 'secret' },
      dbHealth: async () => false,
      redisHealth: async () => false,
    });

    const response = await ctx.app.inject({ method: 'GET', url: '/api/health' });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ ok: true, db: 'down', redis: 'down', version: '0.1.0' });
  });

  it('exposes Prometheus metrics including the documented names', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: 'secret' } });
    await ctx.store.outbox.enqueue({ aggregateId: 'scan-1', eventType: 'check_run', payload: {} });

    const response = await ctx.app.inject({ method: 'GET', url: '/metrics' });
    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('text/plain');
    expect(response.body).toContain('proofgate_scans_total');
    expect(response.body).toContain('proofgate_scan_duration_seconds');
    expect(response.body).toContain('proofgate_webhook_total');
    expect(response.body).toContain('proofgate_verification_total');
    expect(response.body).toMatch(/proofgate_outbox_pending\{[^}]*\}\s+1/);
  });

  it('echoes the incoming trace id and generates one when it is missing', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: 'secret' } });

    const provided = await ctx.app.inject({
      method: 'GET',
      url: '/api/health',
      headers: { 'x-request-id': 'trace-from-client' },
    });
    expect(provided.headers['x-request-id']).toBe('trace-from-client');

    const generated = await ctx.app.inject({ method: 'GET', url: '/api/health' });
    expect(typeof generated.headers['x-request-id']).toBe('string');
    expect(String(generated.headers['x-request-id']).length).toBeGreaterThan(0);

    // Error responses carry it too.
    const missing = await ctx.app.inject({
      method: 'GET',
      url: '/api/nope',
      headers: { 'x-request-id': 'trace-on-error' },
    });
    expect(missing.statusCode).toBe(404);
    expect(missing.headers['x-request-id']).toBe('trace-on-error');
  });

  it('answers unknown routes with the documented error shape', async () => {
    ctx = await createTestServer({ env: { GITHUB_WEBHOOK_SECRET: 'secret' } });
    const response = await ctx.app.inject({ method: 'GET', url: '/api/nope' });
    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual({
      error: { code: 'not_found', message: 'no route for GET /api/nope' },
    });
  });
});
