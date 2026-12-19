import { describe, expect, it } from 'vitest';
import { buildCFG } from '../src/analysis/cfg-builder';
import { allFunctions, firstFunction } from './helpers';

function edgesOf(code: string) {
  const fn = firstFunction(code);
  const cfg = buildCFG(fn);
  return { cfg, fn };
}

describe('CFG builder', () => {
  it('always creates entry (0) and exit (1) blocks', () => {
    const { cfg } = edgesOf('function f(a) { return a; }');
    expect(cfg.entry).toBe(0);
    expect(cfg.exit).toBe(1);
    expect(cfg.blocks[0]!.kind).toBe('entry');
    expect(cfg.blocks[1]!.kind).toBe('exit');
  });

  it('marks an early-return auth guard on the surviving edge', () => {
    const { cfg } = edgesOf(`
      function handler(req, res) {
        if (!req.user) return res.status(401).json({ error: 'unauthorized' });
        return res.json({ ok: true });
      }
    `);

    const branch = cfg.blocks.find((block) => block.kind === 'branch')!;
    expect(branch).toBeDefined();

    const guardedEdge = branch.edges.find((edge) => edge.flags?.authGuarded);
    expect(guardedEdge).toBeDefined();
    expect(guardedEdge!.kind).toBe('false');
  });

  it('marks a path containment check as sanitising on the surviving edge', () => {
    const { cfg } = edgesOf(`
      function read(base, name) {
        const target = path.resolve(base, name);
        if (!target.startsWith(path.resolve(base))) return null;
        return fs.readFileSync(target);
      }
    `);

    const branch = cfg.blocks.find((block) => block.kind === 'branch')!;
    const sanitized = branch.edges.find((edge) => edge.flags?.sanitized);
    expect(sanitized).toBeDefined();
    expect(sanitized!.flags!.sanitized).toContain('target');
  });

  it('does not mark a non-terminating auth check as a guard', () => {
    const { cfg } = edgesOf(`
      function handler(req, res) {
        if (!req.user) { req.logged = false; }
        return res.json({ ok: true });
      }
    `);
    const branch = cfg.blocks.find((block) => block.kind === 'branch')!;
    expect(branch.edges.some((edge) => edge.flags?.authGuarded)).toBe(false);
  });

  it('creates a back edge for loops', () => {
    const { cfg } = edgesOf(`
      function sum(items) {
        let total = 0;
        for (const item of items) { total += item; }
        return total;
      }
    `);
    const hasBackEdge = cfg.blocks.some((block) => block.edges.some((edge) => edge.kind === 'back'));
    expect(hasBackEdge).toBe(true);
  });

  it('terminates a block on throw and links it to exit', () => {
    const { cfg } = edgesOf(`
      function f(x) {
        if (!x) throw new Error('bad');
        return x;
      }
    `);
    const throwEdge = cfg.blocks.flatMap((block) => block.edges).find((edge) => edge.kind === 'throw');
    expect(throwEdge).toBeDefined();
    expect(throwEdge!.to).toBe(cfg.exit);
  });

  it('adds exception edges from the try region to the catch block', () => {
    const { cfg } = edgesOf(`
      function f(x) {
        try { risky(x); } catch (error) { return null; }
        return x;
      }
    `);
    const exceptionEdges = cfg.blocks.flatMap((block) => block.edges).filter((edge) => edge.kind === 'exception');
    expect(exceptionEdges.length).toBeGreaterThan(0);
  });

  it('handles a concise arrow body', () => {
    const [fn] = allFunctions('const handler = (req, res) => res.send(req.query.q);');
    const cfg = buildCFG(fn!);
    expect(cfg.conciseReturn).toBeDefined();
  });
});
