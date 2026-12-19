import { describe, expect, it } from 'vitest';
import { analyzeRepo, indexRepository } from '../src/index';
import { parseConfig } from '@proofgate/types';
import { fixtureRoot } from './helpers';

const rootDir = fixtureRoot('express-vuln');
const config = parseConfig({}).config;

const indexed = indexRepository({ rootDir, config });
const routes = indexed.routes;
const routeByPath = (method: string, routePath: string) =>
  routes.find((route) => route.method === method && route.path === routePath);

const result = analyzeRepo({ rootDir });
const findingsFor = (ruleId: string) => result.findings.filter((finding) => finding.ruleId === ruleId);

describe('express recognizer', () => {
  it('resolves router mounts across files', () => {
    expect(routeByPath('GET', '/api/users/:id')).toBeDefined();
    expect(routeByPath('GET', '/api/users/by-email/:email')).toBeDefined();
    expect(routeByPath('GET', '/api/orders')).toBeDefined();
    expect(routeByPath('DELETE', '/api/orders/:id')).toBeDefined();
    expect(routeByPath('POST', '/api/admin/ping')).toBeDefined();
    expect(routeByPath('GET', '/api/search')).toBeDefined();
  });

  it('applies middleware passed directly to app.use()', () => {
    const orders = routeByPath('GET', '/api/orders')!;
    expect(orders.authGuarded).toBe(true);
    expect(orders.guards.map((guard) => guard.name)).toContain('authMiddleware');
  });

  it('respects statement order: a guard registered after a mount does not protect it', () => {
    const orders = routeByPath('DELETE', '/api/orders/:id')!;
    expect(orders.guards.map((guard) => guard.name)).not.toContain('adminOnly');
  });

  it('applies a later app-level guard to routers mounted after it', () => {
    const ping = routeByPath('POST', '/api/admin/ping')!;
    expect(ping.guards.map((guard) => guard.name)).toContain('adminOnly');
  });

  it('leaves unguarded routes unguarded', () => {
    const user = routeByPath('GET', '/api/users/:id')!;
    expect(user.authGuarded).toBe(false);
    expect(user.guards.every((guard) => !guard.authLike)).toBe(true);
  });

  it('records declared path parameters', () => {
    const user = routeByPath('GET', '/api/users/:id')!;
    expect(user.declaredParams.map((param) => param.name)).toEqual(['id']);
  });
});

describe('SQL injection rule', () => {
  it('finds the interpolated query and blocks the gate', () => {
    const sqli = findingsFor('sqli');
    expect(sqli).toHaveLength(1);
    expect(sqli[0]!.filePath).toBe('src/routes/users.js');
    expect(sqli[0]!.gateAction).toBe('BLOCK');
    expect(sqli[0]!.cwe).toBe('CWE-89');
    expect(sqli[0]!.severity).toBe('CRITICAL');
    expect(sqli[0]!.routeId).toContain('/api/users/:id');
  });

  it('does not flag the parameterised query', () => {
    const byEmail = routeByPath('GET', '/api/users/by-email/:email')!;
    const hits = result.findings.filter((finding) => finding.routeId === byEmail.id);
    expect(hits).toEqual([]);
  });

  it('does not flag the query sanitised through a cross-file helper', () => {
    const numeric = routeByPath('GET', '/api/users/numeric/:id')!;
    const hits = result.findings.filter((finding) => finding.routeId === numeric.id);
    expect(hits).toEqual([]);
  });

  it('builds an attack path from route to sink', () => {
    const finding = findingsFor('sqli')[0]!;
    const kinds = finding.attackPath.map((step) => step.kind);
    expect(kinds[0]).toBe('route');
    expect(kinds).toContain('source');
    expect(kinds[kinds.length - 1]).toBe('sink');
  });
});

describe('NoSQL injection rule', () => {
  it('flags a whole request object used as a query filter', () => {
    const nosqli = findingsFor('nosqli');
    const certain = nosqli.filter((finding) => finding.filePath === 'src/routes/search.js');
    expect(certain).toHaveLength(1);
    expect(certain[0]!.gateAction).toBe('BLOCK');
    expect(certain[0]!.severity).toBe('CRITICAL');
  });

  it('downgrades a scalar request value inside a filter to human review', () => {
    const nosqli = findingsFor('nosqli');
    const uncertain = nosqli.filter((finding) => finding.filePath === 'src/routes/orders.js');
    expect(uncertain).toHaveLength(1);
    expect(uncertain[0]!.status).toBe('needs_human_review');
    expect(uncertain[0]!.gateAction).toBe('WARN');
  });

  it('does not flag the zod-validated query', () => {
    const byName = routeByPath('GET', '/api/search/by-name')!;
    expect(result.findings.filter((finding) => finding.routeId === byName.id)).toEqual([]);
  });
});

describe('command injection rule', () => {
  it('flags exec() with request data', () => {
    const cmd = findingsFor('cmd-exec');
    expect(cmd).toHaveLength(1);
    expect(cmd[0]!.filePath).toBe('src/routes/admin.js');
    expect(cmd[0]!.cvssScore).toBeGreaterThanOrEqual(9);
  });

  it('does not flag spawn() without shell: true', () => {
    const safe = routeByPath('POST', '/api/admin/ping-safe')!;
    expect(result.findings.filter((finding) => finding.routeId === safe.id)).toEqual([]);
  });
});

describe('missing authentication rule', () => {
  it('flags unguarded routes that reach a sink', () => {
    const auth = findingsFor('auth').map((finding) => finding.title);
    expect(auth).toContain('Unauthenticated GET /api/users/:id');
    expect(auth).toContain('Unauthenticated GET /api/search');
  });

  it('never flags guarded routes', () => {
    const guardedIds = ['/api/orders', '/api/orders/:id', '/api/admin/ping', '/api/admin/ping-safe'];
    for (const routePath of guardedIds) {
      const route = routes.find((candidate) => candidate.path === routePath)!;
      const authFindings = findingsFor('auth').filter((finding) => finding.routeId === route.id);
      expect(authFindings).toEqual([]);
    }
  });
});

describe('scan result', () => {
  it('reports a blocking gate with counts and context trace', () => {
    expect(result.gateStatus).toBe('BLOCK');
    expect(result.counts.block).toBeGreaterThan(0);
    expect(result.filesRead).toBe(result.filesTotal);
    expect(result.contextTrace.length).toBe(result.filesTotal);
  });

  it('produces deterministic finding ids', () => {
    const second = analyzeRepo({ rootDir });
    expect(second.findings.map((finding) => finding.id)).toEqual(result.findings.map((finding) => finding.id));
  });
});
