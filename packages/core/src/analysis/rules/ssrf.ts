import type { CoreRule } from './rule-context';
import { makeFinding, privilegesFor } from './helpers';

export const ssrfRule: CoreRule = {
  id: 'ssrf',
  cwe: 'CWE-918',
  title: 'Server-side request forgery',
  description: 'Attacker-controlled request data is used as the URL of an outgoing request.',
  run(ctx) {
    const findings = [];

    for (const run of ctx.routeRuns) {
      for (const hit of run.hits) {
        if (hit.sinkType !== 'HTTP') continue;
        if (hit.taint === 'UNTAINTED' || hit.taint === 'SANITIZED') continue;

        findings.push(
          makeFinding(ctx, {
            ruleId: 'ssrf',
            cwe: 'CWE-918',
            title: `SSRF in ${run.route.method} ${run.route.path}`,
            metrics: {
              AV: 'N',
              AC: 'L',
              PR: privilegesFor(run.route),
              UI: 'N',
              S: 'C',
              C: 'H',
              I: 'L',
              A: 'N',
            },
            hit,
            route: run.route,
            status: hit.taint === 'UNKNOWN' ? 'needs_human_review' : undefined,
            evidence: [
              `route ${run.route.method} ${run.route.path} requests a URL taken from the request`,
              'internal services and cloud metadata endpoints become reachable from outside',
            ],
            remediation:
              'Validate the URL against an allow-list of hosts (and schemes) before fetching it, and block private address ranges.',
          }),
        );
      }
    }

    return findings;
  },
};
