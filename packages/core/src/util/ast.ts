import ts from 'typescript';

/** `db.query` -> ['db', 'query']; `a.b[0].c` -> null (not a pure member path). */
export function memberPath(node: ts.Node | undefined): string[] | null {
  if (!node) return null;
  if (ts.isIdentifier(node)) return [node.text];
  if (ts.isParenthesizedExpression(node)) return memberPath(node.expression);
  if (ts.isPropertyAccessExpression(node)) {
    const left = memberPath(node.expression);
    if (!left) return null;
    return [...left, node.name.text];
  }
  if (ts.isNonNullExpression(node)) return memberPath(node.expression);
  if (ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)) return memberPath(node.expression);
  return null;
}

export function pathText(node: ts.Node | undefined): string {
  const path = memberPath(node);
  if (path) return path.join('.');
  return node ? node.getText().replace(/\s+/g, ' ').slice(0, 80) : '<unknown>';
}

export function rootIdentifier(node: ts.Node | undefined): ts.Identifier | null {
  if (!node) return null;
  if (ts.isIdentifier(node)) return node;
  if (ts.isPropertyAccessExpression(node)) return rootIdentifier(node.expression);
  if (ts.isParenthesizedExpression(node)) return rootIdentifier(node.expression);
  if (ts.isCallExpression(node)) return rootIdentifier(node.expression);
  if (ts.isNonNullExpression(node)) return rootIdentifier(node.expression);
  return null;
}

/** `require('child_process')` -> 'child_process' */
export function requireModuleName(node: ts.Node | undefined): string | null {
  if (!node || !ts.isCallExpression(node)) return null;
  if (!ts.isIdentifier(node.expression) || node.expression.text !== 'require') return null;
  const first = node.arguments[0];
  if (first && ts.isStringLiteralLike(first)) return first.text;
  return null;
}

export function isFunctionLike(node: ts.Node): node is ts.FunctionLikeDeclaration {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

/** `"use server"` at the top of a file or function body. */
export function hasUseServerDirective(node: ts.Node): boolean {
  const body = (node as ts.FunctionLikeDeclaration).body;
  const statements = body && ts.isBlock(body) ? body.statements : undefined;
  const sourceFile = node.getSourceFile();
  const fileStatements = sourceFile.statements;

  const check = (stmts: ts.NodeArray<ts.Statement>): boolean =>
    stmts.some(
      (statement) =>
        ts.isExpressionStatement(statement) &&
        ts.isStringLiteralLike(statement.expression) &&
        statement.expression.text === 'use server',
    );

  if (statements && check(statements)) return true;
  if (check(fileStatements)) return true;
  return false;
}

export function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  const modifiers = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return Boolean(modifiers?.some((modifier) => modifier.kind === kind));
}

export function parameterNames(fn: ts.FunctionLikeDeclaration): string[] {
  return fn.parameters.map((parameter, index) => {
    if (ts.isIdentifier(parameter.name)) return parameter.name.text;
    if (ts.isObjectBindingPattern(parameter.name) || ts.isArrayBindingPattern(parameter.name)) {
      return `{${parameter.name.elements.length}}`;
    }
    return `arg${index}`;
  });
}

/** Deterministic pre-order index of every statement in a file. */
export function buildStatementIndex(sourceFile: ts.SourceFile): Map<ts.Node, number> {
  const index = new Map<ts.Node, number>();
  let counter = 0;
  const visit = (node: ts.Node): void => {
    if (ts.isStatement(node) || ts.isCaseClause(node) || ts.isDefaultClause(node)) {
      index.set(node, counter);
      counter += 1;
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sourceFile, visit);
  return index;
}

/** Index of the statement that encloses (or is) the node. */
export function statementIndexOf(index: Map<ts.Node, number>, node: ts.Node): number {
  let current: ts.Node | undefined = node;
  while (current) {
    const found = index.get(current);
    if (found !== undefined) return found;
    current = current.parent;
  }
  return Number.MAX_SAFE_INTEGER;
}
