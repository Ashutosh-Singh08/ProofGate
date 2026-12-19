import type { CoreRule } from './rule-context';
import { makeFinding } from './helpers';
import { sha256 } from '../../util/hash';

const MAX_PER_FILE = 10;

const SEVERITY_BY_KIND: Record<string, 'CRITICAL' | 'HIGH'> = {
  'private-key': 'CRITICAL',
  'aws-access-key-id': 'CRITICAL',
};

/** Hardcoded credentials found in the analysed context window. */
export const secretsRule: CoreRule = {
  id: 'secrets',
  cwe: 'CWE-798',
  title: 'Hardcoded secret',
  description: 'A credential is embedded in source code.',
  run(ctx) {
    const findings = [];

    for (const fileIR of ctx.repo.fileIRs) {
      if (!ctx.inContext.has(fileIR.filePath)) continue;
      if (fileIR.secrets.length === 0) continue;

      for (const hit of fileIR.secrets.slice(0, MAX_PER_FILE)) {
        const severity = SEVERITY_BY_KIND[hit.kind] ?? 'HIGH';

        findings.push(
          makeFinding(ctx, {
            ruleId: 'secrets',
            cwe: 'CWE-798',
            title: `Hardcoded ${hit.kind} in ${hit.filePath}`,
            metrics:
              severity === 'CRITICAL'
                ? { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' }
                : { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'N', A: 'N' },
            filePath: hit.filePath,
            startLine: hit.line,
            endLine: hit.line,
            symbolName: hit.kind,
            astHash: sha256(`${hit.filePath}:${hit.line}:${hit.kind}`),
            evidence: [
              `${hit.kind} literal (entropy ${hit.entropy.toFixed(2)} bits/char)`,
              `value is redacted in this report: ${hit.redacted}`,
            ],
            remediation:
              'Load the credential from the environment or a secret manager, remove it from version control and rotate it — it must be treated as compromised.',
          }),
        );
      }
    }

    return findings;
  },
};
