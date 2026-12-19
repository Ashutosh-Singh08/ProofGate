import ts from 'typescript';
import { TAINT_RANK, type TaintState } from '@proofgate/types';
import type { Origin, TaintValue } from './types';

export const UNTAINTED_VALUE: TaintValue = { state: 'UNTAINTED', isContainer: false };

export class AnalysisState {
  values = new Map<string, TaintValue>();
  /** True when every path reaching this point passed an auth guard. */
  authGuarded = false;

  clone(): AnalysisState {
    const copy = new AnalysisState();
    copy.values = new Map(this.values);
    copy.authGuarded = this.authGuarded;
    return copy;
  }
}

export function joinValue(a: TaintValue, b: TaintValue): TaintValue {
  const embedsContainer = Boolean(a.embedsContainer || b.embedsContainer);
  const containerKind =
    a.containerKind && b.containerKind
      ? a.containerKind === b.containerKind
        ? a.containerKind
        : 'literal'
      : a.containerKind ?? b.containerKind;

  if (a.state === b.state) {
    return {
      state: a.state,
      isContainer: a.isContainer || b.isContainer,
      containerKind,
      embedsContainer,
      origin: TAINT_RANK[a.state] >= TAINT_RANK[b.state] ? a.origin ?? b.origin : b.origin ?? a.origin,
    };
  }
  const winner = TAINT_RANK[a.state] > TAINT_RANK[b.state] ? a : b;
  const loser = winner === a ? b : a;
  return {
    state: winner.state,
    isContainer: winner.isContainer || loser.isContainer,
    containerKind,
    embedsContainer,
    origin: winner.origin ?? loser.origin,
  };
}

export function joinValues(values: TaintValue[]): TaintValue {
  let result = UNTAINTED_VALUE;
  for (const value of values) result = joinValue(result, value);
  return result;
}

/** Join two states; returns whether the target changed. */
export function joinStates(target: AnalysisState, incoming: AnalysisState): boolean {
  let changed = false;

  for (const [key, value] of incoming.values) {
    const existing = target.values.get(key);
    if (!existing) {
      target.values.set(key, value);
      changed = true;
      continue;
    }
    const joined = joinValue(existing, value);
    if (joined.state !== existing.state || joined.isContainer !== existing.isContainer) {
      target.values.set(key, joined);
      changed = true;
    }
  }

  const authGuarded = target.authGuarded && incoming.authGuarded;
  if (authGuarded !== target.authGuarded) {
    target.authGuarded = authGuarded;
    changed = true;
  }

  return changed;
}

/** Widen every value one step towards UNKNOWN — guarantees fixpoint termination. */
export function widenState(state: AnalysisState): boolean {
  let changed = false;
  for (const [key, value] of state.values) {
    if (value.state === 'TAINTED') continue;
    if (value.state === 'SANITIZED') {
      state.values.set(key, { ...value, state: 'UNKNOWN' });
      changed = true;
      continue;
    }
    if (value.state === 'UNTAINTED') {
      state.values.set(key, { ...value, state: 'UNKNOWN' });
      changed = true;
    }
  }
  return changed;
}

export function applySanitizer(value: TaintValue): TaintValue {
  if (value.state === 'UNTAINTED') return value;
  return { state: 'SANITIZED', isContainer: false, origin: value.origin };
}

export function unknownValue(reason: string, origin?: Origin): TaintValue {
  return {
    state: 'UNKNOWN',
    isContainer: false,
    origin: origin ?? { kind: 'unknown', label: reason, filePath: '', line: 0, steps: [] },
  };
}

/**
 * Field-sensitive lookup.
 *
 * `req.query.id` resolves through the `req.query` container when the exact
 * key is absent, which is what makes whole-container sources (`req.body`,
 * `req.query`, `req.params`) propagate to their properties.
 */
export function lookupValue(state: AnalysisState, key: string): TaintValue {
  const exact = state.values.get(key);
  if (exact) return exact;

  const parts = key.split('.');
  for (let i = parts.length - 1; i >= 1; i -= 1) {
    const prefix = parts.slice(0, i).join('.');
    const found = state.values.get(prefix);
    if (!found) continue;
    if (found.state === 'UNTAINTED') return UNTAINTED_VALUE;
    // A property of a container is a scalar: it can no longer carry operator
    // objects, so container-ness is dropped here.
    return { state: found.state, isContainer: false, origin: found.origin };
  }

  return UNTAINTED_VALUE;
}

/** `a.b.c` / `a['b']` / `a?.b` -> `a.b.c`; anything else -> null. */
export function exprKey(node: ts.Node | undefined): string | null {
  if (!node) return null;
  if (ts.isIdentifier(node)) return node.text;
  if (node.kind === ts.SyntaxKind.ThisKeyword) return 'this';
  if (ts.isPropertyAccessExpression(node)) {
    const left = exprKey(node.expression);
    return left ? `${left}.${node.name.text}` : null;
  }
  if (ts.isElementAccessExpression(node)) {
    const left = exprKey(node.expression);
    const argument = node.argumentExpression;
    if (!left) return null;
    if (ts.isStringLiteralLike(argument)) return `${left}.${argument.text}`;
    if (ts.isNumericLiteral(argument)) return `${left}.${argument.text}`;
    return null;
  }
  if (
    ts.isParenthesizedExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) ||
    ts.isSatisfiesExpression(node)
  ) {
    return exprKey(node.expression);
  }
  return null;
}

export function withStep(origin: Origin | undefined, step: { label: string; filePath: string; line: number }): Origin | undefined {
  if (!origin) return undefined;
  if (origin.steps.length >= 8) return origin;
  return { ...origin, steps: [...origin.steps, step] };
}
