import ts from 'typescript';
import { exprKey } from './taint-state';
import { memberPath, pathText } from '../util/ast';

const VALIDATION_CALL_RE = /^(is|has|assert|validate|check|verify|ensure)[A-Z]/;

/**
 * Guard detection: recognises the two early-return patterns ProofGate reasons
 * about — authentication checks and path-containment checks.
 *
 *   if (!req.user) return res.status(401).json(...)   -> continuation is auth-guarded
 *   if (!p.startsWith(base)) return res.status(400)   -> continuation is sanitised
 */

const AUTH_NAME_RE =
  /(user|users|session|token|auth|jwt|claims|principal|identity|account|role|permission|admin|apiKey|apikey|secret|bearer)/i;

const AUTH_CALL_RE =
  /^(isAuthenticated|isAuthorized|isLoggedIn|isSignedIn|verifyToken|verifyJwt|verifySession|requireAuth|requireUser|requireLogin|requireAdmin|checkAuth|checkSession|authenticate|authorize|ensureAuth|ensureLoggedIn|hasRole|hasPermission|isAdmin|getServerSession|getSession|getToken|getCurrentUser|currentUser|auth|protect|guard)$/i;

export interface EdgeFlags {
  authGuarded?: boolean;
  sanitized?: string[];
}

export interface GuardAnalysis {
  authLike: boolean;
  /** Keys whose taint must be cleared on the surviving path. */
  sanitizedKeys: string[];
}

const AUTH_MIDDLEWARE_RE =
  /(auth|jwt|passport|verify|token|session|require|ensure|protect|guard|login|admin|role|permission|acl|authorize|authenticate|isUser|isAdmin|withUser|needUser)/i;

/** Does this middleware name look like an authentication/authorisation guard? */
export function isAuthMiddlewareName(name: string, extra: string[] = []): boolean {
  if (extra.some((pattern) => name === pattern || name.includes(pattern))) return true;
  const bare = name.replace(/^(async\s+)?/, '').replace(/\(.*$/, '');
  return AUTH_MIDDLEWARE_RE.test(bare);
}

function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isParenthesizedExpression(current) ||
    ts.isNonNullExpression(current) ||
    ts.isAsExpression(current) ||
    ts.isTypeAssertionExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

function isNegation(node: ts.Expression): node is ts.PrefixUnaryExpression {
  return ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken;
}

function isNullish(node: ts.Expression): boolean {
  const inner = unwrap(node);
  return (
    inner.kind === ts.SyntaxKind.NullKeyword ||
    inner.kind === ts.SyntaxKind.UndefinedKeyword ||
    (ts.isIdentifier(inner) && inner.text === 'undefined')
  );
}

function looksAuthLikeExpression(node: ts.Expression): boolean {
  const inner = unwrap(node);
  if (isNegation(inner)) return looksAuthLikeExpression(inner.operand);

  if (ts.isBinaryExpression(inner)) {
    const operator = inner.operatorToken.kind;
    if (
      operator === ts.SyntaxKind.EqualsEqualsToken ||
      operator === ts.SyntaxKind.ExclamationEqualsToken ||
      operator === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      operator === ts.SyntaxKind.ExclamationEqualsEqualsToken
    ) {
      if (isNullish(inner.left) || isNullish(inner.right)) {
        return looksAuthLikeExpression(inner.left) || looksAuthLikeExpression(inner.right);
      }
      return false;
    }
    if (
      operator === ts.SyntaxKind.AmpersandAmpersandToken ||
      operator === ts.SyntaxKind.BarBarToken
    ) {
      return looksAuthLikeExpression(inner.left) || looksAuthLikeExpression(inner.right);
    }
    return false;
  }

  if (ts.isCallExpression(inner)) {
    const path = memberPath(inner.expression);
    const name = path?.[path.length - 1];
    if (name && AUTH_CALL_RE.test(name)) return true;
    return false;
  }

  if (ts.isIdentifier(inner)) {
    return AUTH_NAME_RE.test(inner.text);
  }

  if (ts.isPropertyAccessExpression(inner)) {
    const path = memberPath(inner);
    const last = path?.[path.length - 1] ?? '';
    const root = path?.[0] ?? '';
    if (AUTH_NAME_RE.test(last) && /^(req|request|ctx|context|session|headers|cookies|token|user|auth)/i.test(root)) {
      return true;
    }
    return AUTH_NAME_RE.test(last) && path!.length === 1;
  }

  return false;
}

/** `p.startsWith(base)` / `path.relative(base, p).startsWith('..')` */
function containmentKeys(node: ts.Expression): string[] {
  const inner = unwrap(node);
  if (isNegation(inner)) return containmentKeys(inner.operand);

  if (ts.isBinaryExpression(inner)) {
    const operator = inner.operatorToken.kind;
    if (
      operator === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      operator === ts.SyntaxKind.ExclamationEqualsEqualsToken
    ) {
      const right = unwrap(inner.right);
      if (right.kind === ts.SyntaxKind.FalseKeyword) return containmentKeys(inner.left);
      if (right.kind === ts.SyntaxKind.TrueKeyword) return containmentKeys(inner.left);
    }
    return [];
  }

  if (!ts.isCallExpression(inner)) return [];
  if (!ts.isPropertyAccessExpression(inner.expression)) return [];
  if (inner.expression.name.text !== 'startsWith') return [];

  const receiverPath = memberPath(inner.expression.expression);
  if (!receiverPath) return [];
  // `path.relative(base, p).startsWith('..')` guards the *argument*, not the receiver.
  if (receiverPath.length >= 2 && receiverPath[receiverPath.length - 1] === 'relative') {
    const guarded = inner.expression.expression;
    if (ts.isCallExpression(guarded) && guarded.arguments.length >= 2) {
      return [pathText(guarded.arguments[1]!)];
    }
    return [];
  }
  return [receiverPath.join('.')];
}

export function analyzeGuardCondition(condition: ts.Expression, configured: string[] = []): GuardAnalysis {
  return {
    authLike: looksAuthLikeExpression(condition),
    sanitizedKeys: [...containmentKeys(condition), ...validationKeys(condition, configured)],
  };
}

/**
 * Validation helpers used as early-return guards:
 *
 *   if (!isAllowedUrl(url)) return res.status(400).send('bad');
 *   if (!validateId(id)) throw new BadRequest();
 *
 * The surviving path is treated as sanitised for the arguments of the
 * validator, which is how allow-list checks stop taint without a type change.
 */
export function validationKeys(condition: ts.Expression, configured: string[] = []): string[] {
  const keys: string[] = [];

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const path = memberPath(node.expression);
      const name = path?.[path.length - 1] ?? '';
      const full = path?.join('.') ?? '';
      const isConfigured = configured.some((pattern) => pattern === full || pattern === name);

      if (isConfigured || VALIDATION_CALL_RE.test(name)) {
        for (const argument of node.arguments) {
          const key = exprKey(argument);
          if (key) keys.push(key);
        }
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(condition);
  return keys;
}

/**
 * Decide which outgoing edge of a branch block carries guard flags, given
 * whether each side terminates (early return / throw).
 */
export function guardEdgeFlags(
  condition: ts.Expression,
  thenTerminates: boolean,
  elseTerminates: boolean,
  configured: string[] = [],
): { onTrue?: EdgeFlags; onFalse?: EdgeFlags } {
  const { authLike, sanitizedKeys } = analyzeGuardCondition(condition, configured);
  const result: { onTrue?: EdgeFlags; onFalse?: EdgeFlags } = {};

  if (!thenTerminates && !elseTerminates) return result;
  if (thenTerminates && elseTerminates) return result;

  const survivorIsTrue = elseTerminates; // only the `true` side continues
  const flags: EdgeFlags = {};
  if (authLike) flags.authGuarded = true;
  if (sanitizedKeys.length > 0) flags.sanitized = sanitizedKeys;
  if (!flags.authGuarded && !flags.sanitized) return result;

  if (survivorIsTrue) result.onTrue = flags;
  else result.onFalse = flags;

  return result;
}
