import ts from 'typescript';
import type { GuardNode } from '@proofgate/types';
import type { FunctionRef } from './types';
import { analyzeGuardCondition, isAuthMiddlewareName } from './guards';
import { memberPath } from '../util/ast';

function branchTerminates(branch: ts.Statement | undefined): boolean {
  if (!branch) return false;
  if (ts.isReturnStatement(branch) || ts.isThrowStatement(branch)) return true;
  if (ts.isBlock(branch)) {
    return branch.statements.some(
      (statement) => ts.isReturnStatement(statement) || ts.isThrowStatement(statement) || ts.isThrowStatement(statement),
    );
  }
  return false;
}

const AUTH_CALL_RE =
  /^(isAuthenticated|isAuthorized|isLoggedIn|verifyToken|verifyJwt|verifySession|requireAuth|requireUser|requireLogin|checkAuth|authenticate|authorize|ensureAuth|getServerSession|getSession|getToken|getCurrentUser|currentUser|auth|protect|guard|withAuth)$/;

function findAuthCall(node: ts.Node, sourceFile: ts.SourceFile): { name: string; line: number } | null {
  let found: { name: string; line: number } | null = null;

  const visit = (current: ts.Node): void => {
    if (found) return;
    if (ts.isCallExpression(current)) {
      const path = memberPath(current.expression);
      const name = path?.[path.length - 1];
      if (name && AUTH_CALL_RE.test(name)) {
        found = {
          name: path!.join('.'),
          line: sourceFile.getLineAndCharacterOfPosition(current.getStart(sourceFile)).line + 1,
        };
        return;
      }
    }
    ts.forEachChild(current, visit);
  };

  visit(node);
  return found;
}

/**
 * Detect an inline authentication check inside a route handler.
 *
 * Two shapes are recognised:
 *  1. early-return guard — `if (!req.user) return res.status(401)…`
 *  2. auth helper call   — `const session = await getServerSession()`
 */
export function findInlineAuthGuard(ref: FunctionRef, extraMiddleware: string[] = []): GuardNode | null {
  const body = ref.node.body;
  if (!body) return null;
  const sourceFile = ref.node.getSourceFile();

  let guard: GuardNode | null = null;

  const visit = (node: ts.Node): void => {
    if (guard) return;
    if (ts.isIfStatement(node)) {
      const analysis = analyzeGuardCondition(node.expression);
      const thenTerminates = branchTerminates(node.thenStatement);
      const elseTerminates = branchTerminates(node.elseStatement);
      if (analysis.authLike && (thenTerminates !== elseTerminates)) {
        guard = {
          name: node.expression.getText(sourceFile).slice(0, 60),
          kind: 'inline-check',
          authLike: true,
          filePath: ref.relPath,
          line: sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1,
          orderIdx: 0,
          reason: 'early-return authentication check inside the handler',
        };
        return;
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(body);
  if (guard) return guard;

  const call = findAuthCall(body, sourceFile);
  if (call && isAuthMiddlewareName(call.name, extraMiddleware)) {
    return {
      name: call.name,
      kind: 'inline-check',
      authLike: true,
      filePath: ref.relPath,
      line: call.line,
      orderIdx: 0,
      reason: 'handler calls an authentication helper',
    };
  }

  return null;
}
