import ts from 'typescript';
import type { Env } from '../indexers/env';
import { memberPath, requireModuleName, rootIdentifier } from '../util/ast';

export interface CallInfo {
  /** Member path of the callee, e.g. ['db', 'query']. Empty for dynamic callees. */
  path: string[];
  /** `db.query` */
  full: string;
  /** last segment, e.g. `query` */
  name: string;
  /** first segment, e.g. `db` */
  root: string;
  /** Everything before the last segment, e.g. `db`. */
  receiver: string | null;
  receiverPath: string[];
  /** Module the root identifier was imported from, when known. */
  module: string | null;
  /** Imported name of the root identifier, when known. */
  importedName: string | null;
  /** True when the callee is an element access with a non-literal key. */
  dynamic: boolean;
}

export function describeCall(env: Env, call: ts.CallExpression): CallInfo {
  const expression = call.expression;
  const path = memberPath(expression) ?? [];
  const sourceFile = call.getSourceFile();
  const relPath = env.relPath(sourceFile);
  const importMap = env.importMaps.get(relPath);

  let module: string | null = null;
  let importedName: string | null = null;

  const root = rootIdentifier(expression);
  if (root && importMap) {
    const local = importMap.byLocal.get(root.text);
    if (local) {
      module = local.module;
      importedName = local.imported;
    }
  }

  // `require('child_process').exec(...)`
  if (!module && ts.isPropertyAccessExpression(expression)) {
    const required = requireModuleName(expression.expression);
    if (required) module = required;
  }

  const dynamic = ts.isElementAccessExpression(expression);

  return {
    path,
    full: path.length > 0 ? path.join('.') : expression.getText().slice(0, 60),
    name: path.length > 0 ? path[path.length - 1]! : '',
    root: path.length > 0 ? path[0]! : '',
    receiver: path.length > 1 ? path.slice(0, -1).join('.') : null,
    receiverPath: path.length > 1 ? path.slice(0, -1) : [],
    module,
    importedName,
    dynamic,
  };
}
