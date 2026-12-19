import ts from 'typescript';
import type { Finding } from '@proofgate/types';
import type { CoreRule } from './rule-context';
import { makeFinding } from './helpers';
import { hashFunction } from '../../memory/ast-normalizer';
import { memberPath } from '../../util/ast';

/** Methods that fetch a single record by an identifier. */
const FINDER_METHODS = new Set([
  'findById',
  'findUnique',
  'findFirst',
  'findOne',
  'findByPk',
  'findOneById',
  'get',
]);

const MODEL_RECEIVER_RE = /^[A-Z][A-Za-z0-9_]*$|(db|collection|repo|repository|model|models)$/i;

const OWNERSHIP_FIELD_RE = /(user_?id|owner_?id|author_?id|account_?id|created_?by|tenant_?id|org_?id)/i;

const USER_CONTEXT_RE = /(req|request|ctx|context|session|auth)\.(user|auth|principal|account|me)\b/;

/**
 * Insecure direct object reference.
 *
 * Heuristic, so always reported for human review rather than blocking:
 * a route exposes an id in its path, the handler looks a record up with that
 * id, and nothing in the query scopes the record to the caller.
 */
export const idorRule: CoreRule = {
  id: 'idor',
  cwe: 'CWE-639',
  title: 'Insecure direct object reference',
  description: 'A record is fetched by a request-supplied id without an ownership check.',
  run(ctx) {
    const findings: Finding[] = [];

    for (const route of ctx.routes.values()) {
      if (route.declaredParams.length === 0) continue;

      const paramNames = route.declaredParams.map((param) => param.name);

      for (const handlerId of route.handlerIds) {
        const ref = ctx.env.functions.get(handlerId);
        const body = ref?.node.body;
        if (!ref || !body) continue;
        const sourceFile = ref.node.getSourceFile();
        const bodyText = body.getText(sourceFile);

        const visit = (node: ts.Node): void => {
          if (ts.isCallExpression(node)) {
            const path = memberPath(node.expression);
            const name = path?.[path.length - 1];
            const receiver = path && path.length > 1 ? path[path.length - 2]! : '';

            if (name && FINDER_METHODS.has(name) && MODEL_RECEIVER_RE.test(receiver)) {
              const argsText = node.arguments.map((argument) => argument.getText(sourceFile)).join(' ');
              const usesParam = paramNames.some(
                (param) =>
                  new RegExp(`params\\.${param}\\b`).test(argsText) || new RegExp(`\\b${param}\\b`).test(argsText),
              );
              const scoped = OWNERSHIP_FIELD_RE.test(argsText) || USER_CONTEXT_RE.test(bodyText);

              if (usesParam && !scoped) {
                const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
                findings.push(
                  makeFinding(ctx, {
                    ruleId: 'idor',
                    cwe: 'CWE-639',
                    title: `IDOR risk in ${route.method} ${route.path}`,
                    metrics: { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' },
                    route,
                    filePath: route.filePath,
                    startLine: line,
                    endLine: line,
                    symbolName: `${route.method} ${route.path}`,
                    astHash: hashFunction(ref.node),
                    status: 'needs_human_review',
                    evidence: [
                      `${name}() is called with an identifier taken from the request`,
                      'no ownership field (userId / ownerId) or authenticated user scopes the query',
                    ],
                    remediation:
                      'Scope the query to the caller, for example Model.findOne({ _id: id, userId: req.user.id }), or verify ownership after loading the record.',
                  }),
                );
              }
            }
          }
          ts.forEachChild(node, visit);
        };

        visit(body);
      }
    }

    return findings;
  },
};
