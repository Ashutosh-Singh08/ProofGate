import ts from 'typescript';
import type { FunctionRef } from '../analysis/types';
import { hasModifier, hasUseServerDirective, isFunctionLike, parameterNames } from '../util/ast';
import type { Env } from './env';

function deriveName(node: ts.FunctionLikeDeclaration, sourceFile: ts.SourceFile): string {
  const named = (node as ts.NamedDeclaration).name;
  if (named && ts.isIdentifier(named)) return named.text;

  const parent = node.parent;
  if (parent) {
    if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
    if (ts.isPropertyAssignment(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
    if (ts.isPropertyDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
    if (ts.isExportAssignment(parent)) return 'default';
    if (ts.isBinaryExpression(parent) && ts.isPropertyAccessExpression(parent.left)) {
      // module.exports = function () {} / exports.foo = function () {}
      return parent.left.name.text;
    }
  }

  const { line } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  return `anonymous@${line + 1}`;
}

function isExported(node: ts.FunctionLikeDeclaration): boolean {
  if (hasModifier(node, ts.SyntaxKind.ExportKeyword)) return true;
  if (hasModifier(node, ts.SyntaxKind.DefaultKeyword)) return true;

  const parent = node.parent;
  if (!parent) return false;
  if (ts.isExportAssignment(parent)) return true;
  if (ts.isVariableDeclaration(parent)) {
    const list = parent.parent;
    const statement = list?.parent;
    if (statement && ts.isVariableStatement(statement) && hasModifier(statement, ts.SyntaxKind.ExportKeyword)) {
      return true;
    }
  }
  if (ts.isBinaryExpression(parent) && ts.isPropertyAccessExpression(parent.left)) {
    const target = parent.left.expression.getText();
    return target === 'module' || target === 'exports';
  }
  return false;
}

/**
 * Register every function-like declaration in the repository.
 *
 * Anonymous route handlers and inline callbacks are registered too — they are
 * the most common place where taint actually reaches a sink.
 */
export function buildFunctionRegistry(env: Env): void {
  for (const [relPath, sourceFile] of env.sourceFiles) {
    const visit = (node: ts.Node): void => {
      if (isFunctionLike(node) && !ts.isGetAccessorDeclaration(node) && !ts.isSetAccessorDeclaration(node)) {
        register(env, relPath, sourceFile, node);
      }
      ts.forEachChild(node, visit);
    };
    ts.forEachChild(sourceFile, visit);
  }
}

function register(env: Env, relPath: string, sourceFile: ts.SourceFile, node: ts.FunctionLikeDeclaration): void {
  const name = deriveName(node, sourceFile);
  const start = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const end = sourceFile.getLineAndCharacterOfPosition(node.getEnd());

  let id = `${relPath}#${name}@${start.line + 1}`;
  if (env.functions.has(id)) {
    id = `${id}:${start.character + 1}`;
  }

  const ref: FunctionRef = {
    id,
    node,
    relPath,
    name,
    startLine: start.line + 1,
    endLine: end.line + 1,
    params: parameterNames(node),
    isExported: isExported(node),
    isAsync: Boolean(node.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.AsyncKeyword)),
    isServerAction: hasUseServerDirective(node),
    isRouteHandler: false,
  };

  env.functions.set(id, ref);
  env.functionIdByNode.set(node, id);

  const parent = node.parent;
  if (
    parent &&
    (ts.isVariableDeclaration(parent) ||
      ts.isPropertyAssignment(parent) ||
      ts.isPropertyDeclaration(parent) ||
      ts.isExportAssignment(parent))
  ) {
    env.functionIdByNode.set(parent, id);
  }
}
