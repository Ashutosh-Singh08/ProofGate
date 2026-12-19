import type { CoreRule } from './rule-context';
import { makeFinding, privilegesFor } from './helpers';

export const sqliRule: CoreRule = {
  id: 'sqli',
  cwe: 'CWE-89',
  title: 'SQL injection',
  description: 'Attacker-controlled request data reaches a SQL statement without parameterisation.',
  run(ctx) {
    const findings = [];

    for (const run of ctx.routeRuns) {
      for (const hit of run.hits) {
        if (hit.sinkType !== 'SQL') continue;
        if (hit.taint === 'UNTAINTED' || hit.taint === 'SANITIZED') continue;

        findings.push(
          makeFinding(ctx, {
            ruleId: 'sqli',
            cwe: 'CWE-89',
            title: `SQL injection in ${run.route.method} ${run.route.path}`,
            metrics: {
              AV: 'N',
              AC: 'L',
              PR: privilegesFor(run.route),
              UI: 'N',
              S: 'U',
              C: 'H',
              I: 'H',
              A: 'H',
            },
            hit,
            route: run.route,
            status: hit.taint === 'UNKNOWN' ? 'needs_human_review' : undefined,
            evidence: [
              `route ${run.route.method} ${run.route.path} (${run.route.filePath}:${run.route.startLine}) reaches ${hit.callee}`,
              hit.containerArg
                ? 'the whole request object is interpolated into the statement'
                : 'request data is interpolated into the statement',
            ],
            remediation:
              'Use a parameterised query ($1 / ? / Prisma $queryRaw tagged template) or an ORM builder instead of string interpolation.',
          }),
        );
      }
    }

    return findings;
  },
};
