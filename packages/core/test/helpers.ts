import path from 'node:path';
import ts from 'typescript';

/** Absolute path of a benchmark fixture directory. */
export function fixtureRoot(name: string): string {
  return path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', name);
}

/** Parse a snippet and return its source file. */
export function parseSnippet(code: string, fileName = 'snippet.ts'): ts.SourceFile {
  return ts.createSourceFile(fileName, code, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
}

/** First function declaration inside a snippet. */
export function firstFunction(code: string): ts.FunctionDeclaration {
  const sourceFile = parseSnippet(code);
  for (const statement of sourceFile.statements) {
    if (ts.isFunctionDeclaration(statement)) return statement;
  }
  throw new Error('no function declaration found in snippet');
}

/** Every function-like declaration inside a snippet. */
export function allFunctions(code: string): ts.FunctionLikeDeclaration[] {
  const sourceFile = parseSnippet(code);
  const found: ts.FunctionLikeDeclaration[] = [];
  const visit = (node: ts.Node): void => {
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node)
    ) {
      found.push(node);
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sourceFile, visit);
  return found;
}
