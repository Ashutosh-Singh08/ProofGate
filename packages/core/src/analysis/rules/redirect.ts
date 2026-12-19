import type { CoreRule } from './rule-context';
import { makeFinding, privilegesFor } from './helpers';

export const redirectRule: CoreRule = {
  id: 'redirect',
  cwe: 'CWE-601',
  title: 'Open redirect',
  description: 'Attacker-controlled request data is used as a redirect target.',
  run(ctx) {
    const findings = [];

    for (const run of ctx.routeRuns) {
      for (const hit of run.hits) {
        if (hit.sinkType !== 'REDIRECT') continue;
        if (hit.taint === 'UNTAINTED' || hit.taint === 'SANITIZED') continue;

        findings.push(
          makeFinding(ctx, {
            ruleId: 'redirect',
            cwe: 'CWE-601',
            title: `Open redirect in ${run.route.method} ${run.route.path}`,
            metrics: {
              AV: 'N',
              AC: 'L',
              PR: privilegesFor(run.route),
              UI: 'R',
              S: 'U',
              C: 'L',
              I: 'L',
              A: 'N',
            },
            hit,
            route: run.route,
            status: hit.taint === 'UNKNOWN' ? 'needs_human_review' : undefined,
            evidence: [
              `route ${run.route.method} ${run.route.path} redirects to a target taken from the request`,
              'the trusted domain can be used to make phishing links look legitimate',
            ],
            remediation:
              'Redirect only to a relative path, or validate the target against an allow-list of hosts before redirecting.',
          }),
        );
      }
    }

    return findings;
  },
};
