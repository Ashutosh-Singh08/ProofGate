import ts from 'typescript';
import type { ConfigIssue } from '@proofgate/types';
import { memberPath } from '../util/ast';

function propertyValue(object: ts.ObjectLiteralExpression, name: string): ts.Expression | null {
  for (const property of object.properties) {
    if (!ts.isPropertyAssignment(property)) continue;
    const key = ts.isIdentifier(property.name) || ts.isStringLiteralLike(property.name) ? property.name.text : null;
    if (key === name) return property.initializer;
  }
  return null;
}

function isWildcardOrigin(expression: ts.Expression | null): boolean {
  if (!expression) return false;
  return ts.isStringLiteralLike(expression)
    ? expression.text === '*'
    : expression.kind === ts.SyntaxKind.TrueKeyword;
}

function isTrue(expression: ts.Expression | null): boolean {
  return expression?.kind === ts.SyntaxKind.TrueKeyword;
}

function isFalse(expression: ts.Expression | null): boolean {
  return expression?.kind === ts.SyntaxKind.FalseKeyword;
}

/** Detectors for insecure configuration in JavaScript/TypeScript source. */
export function scanConfigIssues(sourceFile: ts.SourceFile, relPath: string): ConfigIssue[] {
  const issues: ConfigIssue[] = [];
  const lineOf = (node: ts.Node): number =>
    sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const path = memberPath(node.expression);
      const name = path?.[path.length - 1];
      const first = node.arguments[0];

      if (name === 'cors' && first && ts.isObjectLiteralExpression(first)) {
        const origin = propertyValue(first, 'origin');
        const credentials = propertyValue(first, 'credentials');
        if (isWildcardOrigin(origin)) {
          issues.push({
            kind: isTrue(credentials) ? 'cors-wildcard-with-credentials' : 'cors-wildcard',
            filePath: relPath,
            line: lineOf(node),
            message: isTrue(credentials)
              ? 'CORS allows any origin together with credentials, so any site can read authenticated responses'
              : 'CORS allows any origin',
            severityHint: isTrue(credentials) ? 'HIGH' : 'LOW',
          });
        }
      }
    }

    if (ts.isObjectLiteralExpression(node)) {
      if (isFalse(propertyValue(node, 'rejectUnauthorized'))) {
        issues.push({
          kind: 'tls-verification-disabled',
          filePath: relPath,
          line: lineOf(node),
          message: 'rejectUnauthorized: false disables TLS certificate validation',
          severityHint: 'HIGH',
        });
      }

      const cookie = propertyValue(node, 'cookie');
      if (cookie && ts.isObjectLiteralExpression(cookie)) {
        const insecure: string[] = [];
        if (isFalse(propertyValue(cookie, 'secure'))) insecure.push('secure: false');
        if (isFalse(propertyValue(cookie, 'httpOnly'))) insecure.push('httpOnly: false');
        if (insecure.length > 0) {
          issues.push({
            kind: 'insecure-cookie',
            filePath: relPath,
            line: lineOf(node),
            message: `session cookie is not protected (${insecure.join(', ')})`,
            severityHint: 'MEDIUM',
          });
        }
      }
    }

    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const left = node.left.getText(sourceFile).replace(/\s+/g, '');
      const right = node.right;
      if (
        /NODE_TLS_REJECT_UNAUTHORIZED$/.test(left) &&
        ts.isStringLiteralLike(right) &&
        right.text === '0'
      ) {
        issues.push({
          kind: 'tls-verification-disabled',
          filePath: relPath,
          line: lineOf(node),
          message: 'NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS certificate validation process-wide',
          severityHint: 'HIGH',
        });
      }
    }

    ts.forEachChild(node, visit);
  };

  ts.forEachChild(sourceFile, visit);
  return issues;
}

/** Detectors for Dockerfiles (plain text, not part of the TypeScript program). */
export function scanDockerfile(text: string, relPath: string): ConfigIssue[] {
  const issues: ConfigIssue[] = [];
  const lines = text.split(/\r?\n/);

  lines.forEach((rawLine, index) => {
    const line = rawLine.trim();
    if (/^USER\s+root\s*$/i.test(line)) {
      issues.push({
        kind: 'dockerfile-root-user',
        filePath: relPath,
        line: index + 1,
        message: 'the container runs as root',
        severityHint: 'MEDIUM',
      });
    }
    if (/^FROM\s+\S+:latest\s*$/i.test(line)) {
      issues.push({
        kind: 'dockerfile-latest-tag',
        filePath: relPath,
        line: index + 1,
        message: 'the base image is pinned to :latest, so builds are not reproducible',
        severityHint: 'LOW',
      });
    }
  });

  return issues;
}
