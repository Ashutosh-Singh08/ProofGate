import type { CoreRule } from './rule-context';
import { makeFinding, privilegesFor } from './helpers';

export const cmdExecRule: CoreRule = {
  id: 'cmd-exec',
  cwe: 'CWE-78',
  title: 'OS command injection',
  description: 'Attacker-controlled request data reaches a shell command.',
  run(ctx) {
    const findings = [];

    for (const run of ctx.routeRuns) {
      for (const hit of run.hits) {
        if (hit.sinkType !== 'CMD') continue;
        if (hit.taint === 'UNTAINTED' || hit.taint === 'SANITIZED') continue;

        findings.push(
          makeFinding(ctx, {
            ruleId: 'cmd-exec',
            cwe: 'CWE-78',
            title: `Command injection in ${run.route.method} ${run.route.path}`,
            metrics: {
              AV: 'N',
              AC: 'L',
              PR: privilegesFor(run.route),
              UI: 'N',
              S: 'C',
              C: 'H',
              I: 'H',
              A: 'H',
            },
            hit,
            route: run.route,
            status: hit.taint === 'UNKNOWN' ? 'needs_human_review' : undefined,
            evidence: [
              `route ${run.route.method} ${run.route.path} reaches ${hit.callee} with request data`,
              'shell metacharacters in the input are interpreted by the operating system',
            ],
            remediation:
              'Use execFile/spawn with an argument array (never shell: true), and validate the input against an allow-list.',
          }),
        );
      }
    }

    return findings;
  },
};
