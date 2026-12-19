import { describe, expect, it } from 'vitest';
import {
  AnalysisState,
  applySanitizer,
  exprKey,
  joinStates,
  joinValue,
  lookupValue,
  widenState,
} from '../src/analysis/taint-state';
import { parseSnippet } from './helpers';

function stateWith(entries: Array<[string, 'UNTAINTED' | 'SANITIZED' | 'UNKNOWN' | 'TAINTED']>): AnalysisState {
  const state = new AnalysisState();
  for (const [key, taint] of entries) {
    state.values.set(key, { state: taint, isContainer: true });
  }
  return state;
}

describe('taint state', () => {
  it('derives property taint from a tainted container', () => {
    const state = stateWith([['req.query', 'TAINTED']]);
    const value = lookupValue(state, 'req.query.search');
    expect(value.state).toBe('TAINTED');
    expect(value.isContainer).toBe(false);
  });

  it('returns untainted for unknown prefixes', () => {
    const state = stateWith([['req.query', 'TAINTED']]);
    expect(lookupValue(state, 'res.status').state).toBe('UNTAINTED');
  });

  it('prefers an exact key over the container prefix', () => {
    const state = stateWith([['req.query', 'TAINTED']]);
    state.values.set('req.query.safe', { state: 'SANITIZED', isContainer: false });
    expect(lookupValue(state, 'req.query.safe').state).toBe('SANITIZED');
  });

  it('joins to the more dangerous state', () => {
    expect(joinValue({ state: 'UNTAINTED', isContainer: false }, { state: 'TAINTED', isContainer: false }).state).toBe(
      'TAINTED',
    );
    expect(joinValue({ state: 'SANITIZED', isContainer: false }, { state: 'UNKNOWN', isContainer: false }).state).toBe(
      'UNKNOWN',
    );
  });

  it('reports whether a join changed the target', () => {
    const target = stateWith([['a', 'TAINTED']]);
    const incoming = stateWith([['a', 'UNTAINTED']]);
    expect(joinStates(target, incoming)).toBe(false);

    const other = stateWith([['b', 'TAINTED']]);
    expect(joinStates(target, other)).toBe(true);
  });

  it('only keeps authGuarded when every incoming path is guarded', () => {
    const target = new AnalysisState();
    target.authGuarded = true;

    const guarded = new AnalysisState();
    guarded.authGuarded = true;
    expect(joinStates(target, guarded)).toBe(false);
    expect(target.authGuarded).toBe(true);

    const unguarded = new AnalysisState();
    unguarded.authGuarded = false;
    expect(joinStates(target, unguarded)).toBe(true);
    expect(target.authGuarded).toBe(false);
  });

  it('widens towards UNKNOWN to guarantee termination', () => {
    const state = stateWith([
      ['a', 'SANITIZED'],
      ['b', 'TAINTED'],
      ['c', 'UNTAINTED'],
    ]);
    expect(widenState(state)).toBe(true);
    expect(state.values.get('a')!.state).toBe('UNKNOWN');
    expect(state.values.get('b')!.state).toBe('TAINTED');
    expect(state.values.get('c')!.state).toBe('UNKNOWN');
  });

  it('clears taint through a sanitizer', () => {
    expect(applySanitizer({ state: 'TAINTED', isContainer: true }).state).toBe('SANITIZED');
    expect(applySanitizer({ state: 'UNTAINTED', isContainer: false }).state).toBe('UNTAINTED');
  });
});

describe('exprKey', () => {
  const keysOf = (code: string): string | null => {
    const sourceFile = parseSnippet(code);
    const statement = sourceFile.statements[0]!;
    // `const x = <expression>;`
    const declaration = (statement as never as { declarationList: { declarations: Array<{ initializer: unknown }> } })
      .declarationList.declarations[0]!;
    return exprKey(declaration.initializer as never);
  };

  it('normalises member chains and string indexes', () => {
    expect(keysOf('const x = req.query.id;')).toBe('req.query.id');
    expect(keysOf('const x = req["query"].id;')).toBe('req.query.id');
    expect(keysOf('const x = req?.query;')).toBe('req.query');
  });

  it('refuses dynamic keys', () => {
    expect(keysOf('const x = req[key];')).toBeNull();
    expect(keysOf('const x = getQuery();')).toBeNull();
  });
});
