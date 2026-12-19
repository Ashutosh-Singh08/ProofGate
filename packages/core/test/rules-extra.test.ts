import { describe, expect, it } from 'vitest';
import { analyzeRepo } from '../src/index';
import { fixtureRoot } from './helpers';

const rootDir = fixtureRoot('express-vuln');
const result = analyzeRepo({ rootDir });
const findingsFor = (ruleId: string) => result.findings.filter((finding) => finding.ruleId === ruleId);
const byRoute = (routeFragment: string) =>
  result.findings.filter((finding) => (finding.routeId ?? '').includes(routeFragment) || finding.title.includes(routeFragment));

describe('all ten rules are registered', () => {
  it('reports the rule ids the PRD requires', async () => {
    const { ALL_RULES } = await import('../src/analysis/rules');
    expect(ALL_RULES.map((rule) => rule.id).sort()).toEqual(
      [
        'auth',
        'cmd-exec',
        'config',
        'idor',
        'nosqli',
        'path-traversal',
        'redirect',
        'secrets',
        'sqli',
        'ssrf',
      ].sort(),
    );
  });
});

describe('SSRF rule', () => {
  it('flags a URL taken from the request body', () => {
    const ssrf = findingsFor('ssrf');
    expect(ssrf).toHaveLength(1);
    expect(ssrf[0]!.cwe).toBe('CWE-918');
    expect(ssrf[0]!.gateAction).toBe('BLOCK');
    expect(ssrf[0]!.severity).toBe('CRITICAL');
  });

  it('does not flag the allow-list guarded fetch', () => {
    expect(byRoute('/api/files/fetch-safe').filter((finding) => finding.ruleId === 'ssrf')).toEqual([]);
  });
});

describe('path traversal rule', () => {
  it('flags request data reaching the filesystem', () => {
    const traversal = findingsFor('path-traversal');
    expect(traversal).toHaveLength(1);
    expect(traversal[0]!.cwe).toBe('CWE-22');
    expect(traversal[0]!.filePath).toBe('src/routes/files.js');
    expect(traversal[0]!.gateAction).toBe('BLOCK');
  });

  it('does not flag the path.basename() variant', () => {
    expect(byRoute('/api/files/download-safe').filter((finding) => finding.ruleId === 'path-traversal')).toEqual([]);
  });
});

describe('open redirect rule', () => {
  it('flags an unvalidated redirect target', () => {
    const redirect = findingsFor('redirect');
    expect(redirect).toHaveLength(1);
    expect(redirect[0]!.cwe).toBe('CWE-601');
    expect(redirect[0]!.filePath).toBe('src/routes/files.js');
  });

  it('does not flag the validated redirect', () => {
    expect(byRoute('/api/files/go-safe').filter((finding) => finding.ruleId === 'redirect')).toEqual([]);
  });
});

describe('IDOR rule', () => {
  it('flags a lookup by request id without an ownership check', () => {
    const idor = findingsFor('idor');
    expect(idor).toHaveLength(1);
    expect(idor[0]!.cwe).toBe('CWE-639');
    expect(idor[0]!.status).toBe('needs_human_review');
    expect(idor[0]!.gateAction).toBe('WARN');
    expect(idor[0]!.title).toContain('/api/orders/mine/:id');
  });

  it('does not flag the query scoped to the authenticated user', () => {
    expect(byRoute('/api/orders/scoped').filter((finding) => finding.ruleId === 'idor')).toEqual([]);
  });
});

describe('secrets rule', () => {
  it('flags both hardcoded credentials and never leaks the value', () => {
    const secrets = findingsFor('secrets');
    expect(secrets).toHaveLength(2);
    expect(secrets.map((finding) => finding.symbolName).sort()).toEqual(['aws-access-key-id', 'generic-high-entropy']);

    for (const finding of secrets) {
      expect(finding.cwe).toBe('CWE-798');
      expect(finding.gateAction).toBe('BLOCK');
      const text = JSON.stringify(finding);
      expect(text).not.toContain('AKIAIOSFODNN7EXAMPLE');
      expect(text).not.toContain('f3a9d2c7b1e8456fa90c3d7e2b8a4f16');
    }
  });

  it('does not flag a value read from the environment', () => {
    const secrets = findingsFor('secrets');
    expect(secrets.some((finding) => finding.startLine === 7)).toBe(false);
  });
});

describe('configuration rule', () => {
  it('flags the insecure configuration issues in the fixture', () => {
    const config = findingsFor('config');
    const kinds = config.map((finding) => finding.symbolName).sort();

    expect(kinds).toEqual(
      [
        'cors-wildcard-with-credentials',
        'dockerfile-latest-tag',
        'dockerfile-root-user',
        'insecure-cookie',
        'tls-verification-disabled',
      ].sort(),
    );

    const cors = config.find((finding) => finding.symbolName === 'cors-wildcard-with-credentials')!;
    expect(cors.cwe).toBe('CWE-942');

    const tls = config.find((finding) => finding.symbolName === 'tls-verification-disabled')!;
    expect(tls.cwe).toBe('CWE-295');
    expect(tls.filePath).toBe('src/tls.js');

    const docker = config.find((finding) => finding.symbolName === 'dockerfile-root-user')!;
    expect(docker.filePath).toBe('Dockerfile');
  });
});

describe('validation guards', () => {
  it('treats an early-return validator as sanitising its argument', () => {
    const safeRoutes = ['/api/files/fetch-safe', '/api/files/go-safe'];
    for (const route of safeRoutes) {
      const taintFindings = byRoute(route).filter((finding) =>
        ['ssrf', 'redirect', 'path-traversal', 'sqli', 'nosqli', 'cmd-exec'].includes(finding.ruleId),
      );
      expect(taintFindings).toEqual([]);
    }
  });
});
