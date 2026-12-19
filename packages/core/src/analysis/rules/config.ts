import type { CoreRule } from './rule-context';
import { makeFinding } from './helpers';
import { sha256 } from '../../util/hash';
import type { CvssMetrics } from '../cvss';

interface ConfigRule {
  cwe: string;
  title: string;
  metrics: CvssMetrics;
  remediation: string;
}

const RULES: Record<string, ConfigRule> = {
  'cors-wildcard-with-credentials': {
    cwe: 'CWE-942',
    title: 'Permissive CORS with credentials',
    metrics: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'U', C: 'H', I: 'N', A: 'N' },
    remediation: 'Set an explicit allow-list of origins; never combine `origin: "*"` with `credentials: true`.',
  },
  'cors-wildcard': {
    cwe: 'CWE-942',
    title: 'Permissive CORS policy',
    metrics: { AV: 'N', AC: 'L', PR: 'N', UI: 'R', S: 'U', C: 'L', I: 'N', A: 'N' },
    remediation: 'Restrict `origin` to the hosts that actually need cross-origin access.',
  },
  'tls-verification-disabled': {
    cwe: 'CWE-295',
    title: 'TLS certificate validation disabled',
    metrics: { AV: 'N', AC: 'H', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' },
    remediation: 'Keep certificate validation enabled and trust the correct CA instead of disabling verification.',
  },
  'insecure-cookie': {
    cwe: 'CWE-614',
    title: 'Session cookie without secure flags',
    metrics: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' },
    remediation: 'Set `cookie: { secure: true, httpOnly: true, sameSite: "lax" }` for session cookies.',
  },
  'dockerfile-root-user': {
    cwe: 'CWE-250',
    title: 'Container runs as root',
    metrics: { AV: 'L', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' },
    remediation: 'Create a non-root user in the image and switch to it with `USER app` before the entrypoint.',
  },
  'dockerfile-latest-tag': {
    cwe: 'CWE-1188',
    title: 'Unpinned base image',
    metrics: { AV: 'N', AC: 'H', PR: 'N', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' },
    remediation: 'Pin the base image to a specific version or digest so builds are reproducible.',
  },
};

/** Insecure configuration found in the analysed context window. */
export const configRule: CoreRule = {
  id: 'config',
  cwe: 'CWE-16',
  title: 'Insecure configuration',
  description: 'A security-relevant configuration value is unsafe.',
  run(ctx) {
    const findings = [];

    for (const fileIR of ctx.repo.fileIRs) {
      if (!ctx.inContext.has(fileIR.filePath)) continue;

      for (const issue of fileIR.configIssues) {
        const rule = RULES[issue.kind];
        if (!rule) continue;

        findings.push(
          makeFinding(ctx, {
            ruleId: 'config',
            cwe: rule.cwe,
            title: `${rule.title} (${issue.filePath}:${issue.line})`,
            metrics: rule.metrics,
            filePath: issue.filePath,
            startLine: issue.line,
            endLine: issue.line,
            symbolName: issue.kind,
            astHash: sha256(`${issue.filePath}:${issue.line}:${issue.kind}`),
            evidence: [issue.message],
            remediation: rule.remediation,
          }),
        );
      }
    }

    return findings;
  },
};
