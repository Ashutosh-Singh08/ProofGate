import type { CoreRule } from './rule-context';
import { makeFinding, privilegesFor } from './helpers';

export const pathTraversalRule: CoreRule = {
  id: 'path-traversal',
  cwe: 'CWE-22',
  title: 'Path traversal',
  description: 'Attacker-controlled request data reaches a filesystem path.',
  run(ctx) {
    const findings = [];

    for (const run of ctx.routeRuns) {
      for (const hit of run.hits) {
        if (hit.sinkType !== 'FS') continue;
        if (hit.taint === 'UNTAINTED' || hit.taint === 'SANITIZED') continue;

        findings.push(
          makeFinding(ctx, {
            ruleId: 'path-traversal',
            cwe: 'CWE-22',
            title: `Path traversal in ${run.route.method} ${run.route.path}`,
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
            status: hit.taint === 'UNKNOWN' ? 'needs_human_review' : undefined,
            evidence: [
              `route ${run.route.method} ${run.route.path} builds a filesystem path from request data`,
              'sequences such as ../../ can escape the intended directory',
            ],
            remediation:
              'Use path.basename(), or resolve against a base directory and reject anything that does not start with it: `const p = path.resolve(base, x); if (!p.startsWith(path.resolve(base))) return 400`.',
          }),
        );
      }
    }

    return findings;
  },
};
