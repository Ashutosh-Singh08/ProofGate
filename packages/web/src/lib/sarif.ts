/**
 * Minimal SARIF 2.1.0 builder.
 *
 * Used **only** by the demo proxy route to produce a downloadable file for the
 * committed sample scans — the real SARIF for a real scan always comes from
 * `GET /api/scans/:scanId/sarif` on the server.
 */

import type { Finding, Severity } from '@proofgate/types';

export interface SarifRegion {
  startLine: number;
  endLine: number;
}

export interface SarifLocation {
  physicalLocation: {
    artifactLocation: { uri: string };
    region: SarifRegion;
  };
}

export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: SarifLocation[];
  partialFingerprints: Record<string, string>;
  properties: Record<string, unknown>;
}

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  properties: { tags: string[] };
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: { driver: { name: string; informationUri: string; rules: SarifRule[] } };
    results: SarifResult[];
  }>;
}

const LEVEL_BY_SEVERITY: Readonly<Record<Severity, SarifResult['level']>> = {
  CRITICAL: 'error',
  HIGH: 'error',
  MEDIUM: 'warning',
  LOW: 'note',
  INFO: 'note',
};

export function buildSarifLog(findings: readonly Finding[], toolName = 'ProofGate'): SarifLog {
  const rules = new Map<string, SarifRule>();
  const results: SarifResult[] = findings.map((finding) => {
    if (!rules.has(finding.ruleId)) {
      rules.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.ruleId,
        shortDescription: { text: finding.title },
        properties: { tags: [finding.cwe] },
      });
    }
    return {
      ruleId: finding.ruleId,
      level: LEVEL_BY_SEVERITY[finding.severity],
      message: { text: finding.title },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.filePath },
            region: { startLine: finding.startLine, endLine: finding.endLine },
          },
        },
      ],
      partialFingerprints: {
        proofgateFindingId: finding.id,
        proofgateAstHash: finding.astHash,
      },
      properties: {
        cwe: finding.cwe,
        severity: finding.severity,
        gateAction: finding.gateAction,
        cvssScore: finding.cvssScore,
        status: finding.status,
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            informationUri: 'https://github.com/proofgate',
            rules: [...rules.values()],
          },
        },
        results,
      },
    ],
  };
}
