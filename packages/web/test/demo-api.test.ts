import { describe, expect, it } from 'vitest';
import { handleDemoRequest, DEMO_HEADER_NAME } from '../src/lib/demo-api';

function request(method: string, path: string, query = ''): Response {
  return handleDemoRequest({ method, path, query: new URLSearchParams(query) });
}

async function body(response: Response): Promise<unknown> {
  return JSON.parse(await response.text());
}

describe('demo proxy routes', () => {
  it('answers the read routes the dashboard uses', async () => {
    const repos = request('GET', '/api/repos');
    expect(repos.status).toBe(200);
    expect(repos.headers.get(DEMO_HEADER_NAME)).toBe('1');
    expect((await body(repos)) as { items: unknown[] }).toHaveProperty('items');

    const scans = request('GET', '/api/scans', 'repoId=repo-demo-express&limit=2');
    expect(scans.status).toBe(200);
    expect((await body(scans)) as { nextCursor: string | null }).toHaveProperty('nextCursor');

    const detail = request('GET', '/api/scans/scan-demo-1');
    expect(detail.status).toBe(200);
    const detailBody = (await body(detail)) as { scan: { id: string }; findings: unknown[] };
    expect(detailBody.scan.id).toBe('scan-demo-1');
    expect(detailBody.findings.length).toBeGreaterThan(0);

    const decisions = request('GET', '/api/repos/repo-demo-express/decisions', 'status=suspended_drift');
    expect(decisions.status).toBe(200);

    const trends = request('GET', '/api/trends', 'days=30');
    expect(trends.status).toBe(200);
  });

  it('serves a downloadable SARIF file for a sample scan', async () => {
    const response = request('GET', '/api/scans/scan-demo-1/sarif');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('sarif+json');
    expect(response.headers.get('content-disposition')).toContain('scan-demo-1.sarif.json');
    const document = (await body(response)) as { version: string; runs: unknown[] };
    expect(document.version).toBe('2.1.0');
    expect(document.runs).toHaveLength(1);
  });

  it('returns the documented error shape for unknown scans and jobs', async () => {
    const missingScan = request('GET', '/api/scans/nope');
    expect(missingScan.status).toBe(404);
    expect(await body(missingScan)).toEqual({
      error: { code: 'not_found', message: 'no sample scan nope' },
    });

    const missingJob = request('GET', '/api/verifications/nope');
    expect(missingJob.status).toBe(404);
  });

  it('refuses every mutating route in demo mode', async () => {
    for (const response of [
      request('POST', '/api/findings/CWE-89%3Aabc/verify'),
      request('PATCH', '/api/decisions/decision-demo-active'),
      request('POST', '/api/scans'),
      request('GET', '/api/verifications/verify-demo-skipped/events'),
    ]) {
      expect(response.status).toBe(403);
      const payload = (await body(response)) as { error: { code: string; message: string } };
      expect(payload.error.code).toBe('forbidden');
      expect(payload.error.message).toContain('read-only');
      expect(response.headers.get(DEMO_HEADER_NAME)).toBe('1');
    }
  });

  it('404s an unimplemented read route instead of inventing data', async () => {
    const response = request('GET', '/api/unknown');
    expect(response.status).toBe(404);
    expect(((await body(response)) as { error: { code: string } }).error.code).toBe('not_found');
  });
});
