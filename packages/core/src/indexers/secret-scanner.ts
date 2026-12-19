import ts from 'typescript';
import type { SecretHit } from '@proofgate/types';
import { redactSecret, shannonEntropy } from '../util/text';

interface SecretPattern {
  kind: string;
  regex: RegExp;
}

/** Well-known credential shapes — high precision, no entropy needed. */
const PATTERNS: SecretPattern[] = [
  { kind: 'aws-access-key-id', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { kind: 'github-token', regex: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/ },
  { kind: 'slack-token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { kind: 'stripe-secret-key', regex: /\bsk_(live|test)_[A-Za-z0-9]{16,}\b/ },
  { kind: 'google-api-key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { kind: 'private-key', regex: /-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/ },
  { kind: 'jwt', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];

const SECRET_NAME_RE =
  /(secret|pass(word|phrase)?|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?key|credential)/i;

const PLACEHOLDER_RE =
  /^(changeme|change[_-]?me|x{3,}|your[-_ ].*|<.*>|example|placeholder|todo|none|null|undefined|test|dummy|secret|password|abc123|\*+)/i;

const MIN_LENGTH = 16;
const MIN_ENTROPY = 3.5;

function assignedName(node: ts.Node): string | null {
  const parent = node.parent;
  if (!parent) return null;
  if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
  if (ts.isPropertyAssignment(parent)) {
    return ts.isIdentifier(parent.name) || ts.isStringLiteralLike(parent.name) ? parent.name.text : null;
  }
  if (ts.isBinaryExpression(parent)) {
    const left = parent.left;
    if (ts.isIdentifier(left)) return left.text;
    if (ts.isPropertyAccessExpression(left)) return left.name.text;
  }
  return null;
}

/**
 * Find hardcoded credentials.
 *
 * Two signals: known credential shapes (precision) and high-entropy strings
 * assigned to secret-looking names (recall). Placeholders are ignored so
 * `const password = 'changeme'` does not become a finding.
 */
export function scanSecrets(sourceFile: ts.SourceFile, relPath: string): SecretHit[] {
  const hits: SecretHit[] = [];
  const seen = new Set<string>();

  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteralLike(node)) {
      const text = node.text;
      if (text.length >= 8 && !PLACEHOLDER_RE.test(text)) {
        const position = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));

        for (const pattern of PATTERNS) {
          if (!pattern.regex.test(text)) continue;
          const key = `${position.line}:${pattern.kind}`;
          if (seen.has(key)) continue;
          seen.add(key);
          hits.push({
            filePath: relPath,
            line: position.line + 1,
            column: position.character + 1,
            kind: pattern.kind,
            redacted: redactSecret(text),
            entropy: shannonEntropy(text),
          });
          return;
        }

        const name = assignedName(node);
        if (name && SECRET_NAME_RE.test(name) && text.length >= MIN_LENGTH) {
          const entropy = shannonEntropy(text);
          if (entropy >= MIN_ENTROPY) {
            const key = `${position.line}:generic`;
            if (!seen.has(key)) {
              seen.add(key);
              hits.push({
                filePath: relPath,
                line: position.line + 1,
                column: position.character + 1,
                kind: 'generic-high-entropy',
                redacted: redactSecret(text),
                entropy,
              });
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };

  ts.forEachChild(sourceFile, visit);
  return hits;
}
