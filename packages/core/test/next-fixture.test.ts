import { describe, expect, it } from 'vitest';
import { analyzeRepo } from '../src/index';
import { fixtureRoot } from './helpers';

const rootDir = fixtureRoot('next-vuln');
const result = analyzeRepo({ rootDir });
const findingsFor = (ruleId: string) => result.findings.filter((finding) => finding.ruleId === ruleId);

describe('next.js recognizer', () => {
  it('derives the App Router path from the file system', () => {
    const sqli = findingsFor('sqli');
    expect(sqli.some((finding) => finding.routeId === 'app/api/users/[id]/route.js#GET:/api/users/:id')).toBe(true);
  });

  it('treats a Server Action as a public endpoint', () => {
    const action = findingsFor('sqli').find((finding) => finding.filePath === 'app/actions.js');
    expect(action).toBeDefined();
    expect(action!.attackPath[0]!.label).toContain('updateProfile');
  });

  it('accepts an inline authentication guard as protection', () => {
    const authFindings = findingsFor('auth').map((finding) => finding.title);
    expect(authFindings).not.toContain('Unauthenticated POST /api/orders');
  });

  it('reports no findings for the guarded, parameterised route', () => {
    const orders = result.findings.filter((finding) => finding.routeId?.includes('/api/orders'));
    expect(orders).toEqual([]);
  });

  it('flags the unauthenticated dynamic-segment route', () => {
    const auth = findingsFor('auth').map((finding) => finding.title);
    expect(auth).toContain('Unauthenticated GET /api/users/:id');
  });
});
