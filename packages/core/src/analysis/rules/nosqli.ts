import type { CoreRule } from './rule-context';
import { makeFinding, privilegesFor } from './helpers';

/**
 * Methods whose first argument is a *filter object*. Passing a whole request
 * object (or an object literal containing request data) into them allows
 * operator injection such as `{ "$ne": null }`.
 */
const FILTER_METHODS = new Set([
  'find',
  'findOne',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'countDocuments',
  'aggregate',
  'distinct',
  'where',
]);

export const nosqliRule: CoreRule = {
  id: 'nosqli',
  cwe: 'CWE-943',
  title: 'NoSQL injection',
  description: 'Attacker-controlled request data reaches a MongoDB/Mongoose query filter.',
  run(ctx) {
    const findings = [];

    for (const run of ctx.routeRuns) {
      for (const hit of run.hits) {
        if (hit.sinkType !== 'NOSQL') continue;
        if (hit.taint === 'UNTAINTED' || hit.taint === 'SANITIZED') continue;

        const method = hit.callee.split('.').pop() ?? '';
        const dangerous = hit.containerArg || FILTER_METHODS.has(method);
        if (!dangerous) continue;

        // Only a whole request object (or a literal embedding one) can carry
        // operator objects such as { $ne: null } with certainty. A scalar
        // request value inside a filter is reported for review instead.
        const certain = (hit.argIsSourceContainer === true || hit.argContainsContainer === true) && hit.taint === 'TAINTED';

        findings.push(
          makeFinding(ctx, {
            ruleId: 'nosqli',
            cwe: 'CWE-943',
            title: `NoSQL injection in ${run.route.method} ${run.route.path}`,
            metrics: {
              AV: 'N',
              AC: 'L',
              PR: privilegesFor(run.route),
              UI: 'N',
              S: 'U',
              C: 'H',
              I: 'H',
              A: 'N',
            },
            hit,
            route: run.route,
            status: certain ? undefined : 'needs_human_review',
            evidence: [
              `route ${run.route.method} ${run.route.path} passes request data into ${hit.callee}`,
              certain
                ? 'the entire request object is used as a query filter, so $ne/$gt operators can be injected'
                : `a request value is used inside a ${method}() filter and could be an operator object`,
            ],
            remediation:
              'Validate the input with a schema (zod), cast scalars explicitly (new ObjectId(...)), or use express-mongo-sanitize before the query.',
          }),
        );
      }
    }

    return findings;
  },
};
