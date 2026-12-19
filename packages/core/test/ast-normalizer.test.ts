import { describe, expect, it } from 'vitest';
import { canonicalAst, hashFunction } from '../src/memory/ast-normalizer';
import { allFunctions, firstFunction } from './helpers';

describe('AST normalizer', () => {
  it('ignores comments and formatting', () => {
    const a = firstFunction(`
      function handler(req, res) {
        const id = req.params.id;
        return res.send(db.query("SELECT * FROM users WHERE id = " + id));
      }
    `);
    const b = firstFunction(`
      function handler(req,res){
        // sanitized upstream (a lie)
        const id=req.params.id;/* block comment */
        return res.send(db.query("SELECT * FROM users WHERE id = "+id))
      }
    `);

    expect(hashFunction(a)).toBe(hashFunction(b));
  });

  it('changes when the structure changes', () => {
    const before = firstFunction('function f(x) { return db.query(x); }');
    const after = firstFunction('function f(x) { return db.query(x, 1); }');
    expect(hashFunction(before)).not.toBe(hashFunction(after));
  });

  it('changes when an operator changes', () => {
    const before = firstFunction('function f(x) { return a + x; }');
    const after = firstFunction('function f(x) { return a - x; }');
    expect(hashFunction(before)).not.toBe(hashFunction(after));
  });

  it('produces a stable canonical string', () => {
    const [fn] = allFunctions('const handler = async (req) => req.query.id;');
    expect(canonicalAst(fn!)).toContain('Fn(');
    expect(canonicalAst(fn!)).toBe(canonicalAst(fn!));
  });

  it('produces a 64 character sha-256 hash', () => {
    const fn = firstFunction('function f(x) { return x; }');
    expect(hashFunction(fn)).toMatch(/^[a-f0-9]{64}$/);
  });
});
