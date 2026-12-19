import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { AttackPathStepDto, FindingDto } from '../src/protocol';
import { buildAttackPathTree, buildFindingChain, flatten, routeLabel } from '../src/attack-path-model';

function step(overrides: Partial<AttackPathStepDto> & { step: number; kind: AttackPathStepDto['kind'] }): AttackPathStepDto {
  return {
    label: `${overrides.kind} label`,
    detail: `${overrides.kind} detail`,
    filePath: 'src/app.js',
    line: 10,
    ...overrides,
  };
}

function finding(overrides: Partial<FindingDto> = {}): FindingDto {
  return {
    id: 'finding-1',
    ruleId: 'sqli',
    cwe: 'CWE-89',
    title: 'SQL injection',
    severity: 'CRITICAL',
    status: 'newly_introduced',
    filePath: 'src/app.js',
    startLine: 8,
    endLine: 8,
    symbolName: 'handler',
    attackPath: [
      step({ step: 1, kind: 'route', label: 'GET /users/:id', filePath: 'src/app.js', line: 7 }),
      step({ step: 2, kind: 'source', label: 'req.query.id', filePath: 'src/app.js', line: 8 }),
      step({ step: 3, kind: 'call', label: 'runQuery(sql)', filePath: 'src/db.js', line: 5 }),
      step({ step: 4, kind: 'sink', label: 'db.query(sql)', filePath: 'src/db.js', line: 4 }),
    ],
    evidence: [],
    gateAction: 'BLOCK',
    routeId: 'src/app.js#GET:/users/:id',
    remediation: 'Use parameters.',
    ...overrides,
  };
}

describe('routeLabel', () => {
  it('turns a route id into a readable path', () => {
    expect(routeLabel('src/routes/users.js#GET:/api/users/:id')).toBe('GET /api/users/:id');
    expect(routeLabel('src/app.js#POST:/login')).toBe('POST /login');
    expect(routeLabel('src/app.js#handler')).toBe('handler');
    expect(routeLabel('no-hash')).toBe('no-hash');
  });
});

describe('buildFindingChain', () => {
  it('builds Source -> call chain -> Sink', () => {
    const chain = buildFindingChain(finding());

    expect(chain).toHaveLength(1);
    const source = chain[0]!;
    expect(source.kind).toBe('source');
    expect(source.label).toBe('req.query.id');

    const call = source.children[0]!;
    expect(call.kind).toBe('call');
    expect(call.label).toBe('runQuery(sql)');

    const sink = call.children[0]!;
    expect(sink.kind).toBe('sink');
    expect(sink.label).toBe('db.query(sql)');
    expect(sink.children).toEqual([]);
  });

  it('keeps guard and sanitizer steps inside the call chain, in order', () => {
    const chain = buildFindingChain(
      finding({
        attackPath: [
          step({ step: 1, kind: 'source', label: 'req.body.url' }),
          step({ step: 2, kind: 'guard', label: 'isAllowedUrl(url)' }),
          step({ step: 3, kind: 'call', label: 'fetch(url)' }),
          step({ step: 4, kind: 'sanitizer', label: 'encodeURI(url)' }),
          step({ step: 5, kind: 'sink', label: 'http.get(url)' }),
        ],
      }),
    );

    const labels: string[] = [];
    let node = chain[0]!;
    while (node.children.length > 0) {
      node = node.children[0]!;
      labels.push(node.label);
    }

    expect(labels).toEqual(['isAllowedUrl(url)', 'fetch(url)', 'encodeURI(url)', 'http.get(url)']);
  });

  it('says so when the engine recorded no source step', () => {
    const chain = buildFindingChain(
      finding({ attackPath: [step({ step: 1, kind: 'sink', label: 'db.query(sql)' })] }),
    );

    expect(chain[0]!.label).toBe('source not recorded');
    expect(chain[0]!.detail).toContain('no source step');
    expect(chain[0]!.children[0]!.kind).toBe('sink');
  });

  it('does not invent a sink that was not recorded', () => {
    const chain = buildFindingChain(
      finding({ attackPath: [step({ step: 1, kind: 'source', label: 'req.query.id' })] }),
    );

    expect(chain[0]!.children).toEqual([]);
  });
});

describe('buildAttackPathTree', () => {
  it('groups findings under their route', () => {
    const tree = buildAttackPathTree([finding()]);

    expect(tree).toHaveLength(1);
    expect(tree[0]!.kind).toBe('route');
    expect(tree[0]!.label).toBe('GET /users/:id');
    expect(tree[0]!.description).toBe('src/app.js:8');
    expect(tree[0]!.children).toHaveLength(1);
    expect(flatten(tree).map((node) => node.kind)).toEqual(['route', 'source', 'call', 'sink']);
  });

  it('keeps both findings of one route under a single route node', () => {
    const tree = buildAttackPathTree([
      finding(),
      finding({ id: 'finding-2', title: 'Second finding' }),
    ]);

    expect(tree).toHaveLength(1);
    expect(tree[0]!.children).toHaveLength(2);
    expect(tree[0]!.children.map((node) => node.findingId)).toEqual(['finding-1', 'finding-2']);
  });

  it('falls back to the symbol when the finding has no route', () => {
    const withoutRoute = finding({
      routeId: undefined,
      symbolName: 'runQuery',
      filePath: 'src/db.js',
      attackPath: [step({ step: 1, kind: 'source', label: 'sql', filePath: 'src/db.js', line: 2 })],
    });
    const tree = buildAttackPathTree([withoutRoute]);

    expect(tree[0]!.label).toBe('runQuery');
    expect(tree[0]!.description).toBe('src/db.js');
  });

  it('labels the route node from the route step when there is no route id', () => {
    const tree = buildAttackPathTree([finding({ routeId: undefined })]);
    expect(tree[0]!.label).toBe('GET /users/:id');
  });

  it('returns nothing for a clean workspace', () => {
    expect(buildAttackPathTree([])).toEqual([]);
  });
});
