import ts from 'typescript';
import type { ImportEdge } from '@proofgate/types';
import { requireModuleName } from '../util/ast';
import { normalizePosix } from '../util/paths';

export interface LocalImport {
  /** Module specifier as written, e.g. `node:child_process`. */
  module: string;
  /** Exported name, or `default` / `*`. */
  imported: string;
  namespace: boolean;
  line: number;
}

export interface ImportMap {
  /** Local binding -> module it came from. */
  byLocal: Map<string, LocalImport>;
  edges: ImportEdge[];
}

const EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];

function resolveRelative(relPath: string, specifier: string, known: Set<string>): string | null {
  const dir = relPath.includes('/') ? relPath.slice(0, relPath.lastIndexOf('/')) : '';
  const base = normalizePosix(dir ? `${dir}/${specifier}` : specifier);

  const candidates = [base];
  for (const extension of EXTENSIONS) candidates.push(`${base}${extension}`);
  for (const extension of EXTENSIONS) candidates.push(`${base}/index${extension}`);

  for (const candidate of candidates) {
    if (known.has(candidate)) return candidate;
  }
  return null;
}

/**
 * Collect import edges and a local-name -> module map.
 *
 * Handles ES imports, `import x = require(...)` and CommonJS
 * `const { exec } = require('child_process')`.
 */
export function buildImportMap(
  sourceFile: ts.SourceFile,
  relPath: string,
  knownFiles: Set<string>,
): ImportMap {
  const byLocal = new Map<string, LocalImport>();
  const edges: ImportEdge[] = [];

  const push = (
    module: string,
    specifiers: Array<{ imported: string; local: string }>,
    line: number,
    namespace = false,
  ): void => {
    const isRelative = module.startsWith('.');
    const resolved = isRelative ? resolveRelative(relPath, module, knownFiles) : null;
    edges.push({ source: module, resolvedFilePath: resolved, isRelative, specifiers, line });
    for (const specifier of specifiers) {
      byLocal.set(specifier.local, {
        module,
        imported: specifier.imported,
        namespace: namespace && specifier.imported === '*',
        line,
      });
    }
  };

  const lineOf = (node: ts.Node): number => sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

  for (const statement of sourceFile.statements) {
    if (ts.isImportDeclaration(statement) && ts.isStringLiteralLike(statement.moduleSpecifier)) {
      const module = statement.moduleSpecifier.text;
      const specifiers: Array<{ imported: string; local: string }> = [];
      let namespace = false;
      const clause = statement.importClause;
      if (clause) {
        if (clause.name) specifiers.push({ imported: 'default', local: clause.name.text });
        const bindings = clause.namedBindings;
        if (bindings) {
          if (ts.isNamespaceImport(bindings)) {
            namespace = true;
            specifiers.push({ imported: '*', local: bindings.name.text });
          } else {
            for (const element of bindings.elements) {
              specifiers.push({
                imported: element.propertyName ? element.propertyName.text : element.name.text,
                local: element.name.text,
              });
            }
          }
        }
      }
      push(module, specifiers, lineOf(statement), namespace);
      continue;
    }

    if (ts.isImportEqualsDeclaration(statement) && ts.isExternalModuleReference(statement.moduleReference)) {
      const expression = statement.moduleReference.expression;
      if (expression && ts.isStringLiteralLike(expression)) {
        push(expression.text, [{ imported: 'default', local: statement.name.text }], lineOf(statement));
      }
      continue;
    }

    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        const initializer = declaration.initializer;
        const module = requireModuleName(initializer);
        if (!module) continue;
        if (ts.isIdentifier(declaration.name)) {
          push(module, [{ imported: 'default', local: declaration.name.text }], lineOf(declaration));
        } else if (ts.isObjectBindingPattern(declaration.name)) {
          const specifiers = declaration.name.elements
            .filter((element) => !element.dotDotDotToken && ts.isIdentifier(element.name))
            .map((element) => ({
              imported: element.propertyName && ts.isIdentifier(element.propertyName) ? element.propertyName.text : (element.name as ts.Identifier).text,
              local: (element.name as ts.Identifier).text,
            }));
          push(module, specifiers, lineOf(declaration));
        }
      }
    }
  }

  return { byLocal, edges };
}
