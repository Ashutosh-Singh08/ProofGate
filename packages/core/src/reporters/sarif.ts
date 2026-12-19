import type { Finding, ScanResult, Severity } from '@proofgate/types';

/**
 * SARIF 2.1.0 output — the interchange format GitHub code scanning, GitLab and
 * most IDEs accept.
 *
 * Deterministic by construction: rules are ordered by id, results keep the
 * scan's own ordering, and no timestamps are emitted, so re-running a scan on
 * unchanged code produces a byte-identical document.
 */

export const SARIF_VERSION = '2.1.0';
export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const TOOL_NAME = 'ProofGate';
export const TOOL_VERSION = '0.1.0';
export const TOOL_INFORMATION_URI = 'https://github.com/proofgate/proofgate';
export const TOOL_ORG = 'ProofGate';

export type SarifLevel = 'error' | 'warning' | 'note' | 'none';

export interface SarifArtifactLocation {
  uri: string;
  uriBaseId?: string;
}

export interface SarifRegion {
  startLine: number;
  endLine: number;
  startColumn?: number;
}

export interface SarifPhysicalLocation {
  artifactLocation: SarifArtifactLocation;
  region: SarifRegion;
}

export interface SarifLocation {
  physicalLocation: SarifPhysicalLocation;
  message?: { text: string };
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: SarifLocation[];
  partialFingerprints: Record<string, string>;
  properties: Record<string, unknown>;
  suppressions?: Array<{ kind: 'external'; justification: string }>;
}

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  helpUri: string;
  defaultConfiguration: { level: SarifLevel };
  properties: { tags: string[]; precision: string; 'security-severity': string };
}

export interface SarifLog {
  $schema: string;
  version: string;
  runs: Array<{
    tool: { driver: { name: string; organization: string; version: string; informationUri: string; rules: SarifRule[] } };
    invocations: Array<{ executionSuccessful: boolean; toolExecutionNotifications: Array<{ level: SarifLevel; message: { text: string } }> }>;
    results: SarifResult[];
    properties: Record<string, unknown>;
  }>;
}

const SEVERITY_RANK: Record<Severity, number> = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

export function levelFor(finding: Finding): SarifLevel {
  if (finding.gateAction === 'BLOCK') return 'error';
  if (finding.gateAction === 'WARN') return 'warning';
  return 'note';
}

function ruleName(ruleId: string): string {
  return ruleId
    .split(/[-_]/)
    .map((part) => (part.length > 0 ? part[0]!.toUpperCase() + part.slice(1) : part))
    .join('');
}

function helpUri(cwe: string): string {
  const id = cwe.replace(/^CWE-/, '');
  return `https://cwe.mitre.org/data/definitions/${id}.html`;
}

export function toSarif(result: ScanResult): SarifLog {
  const ruleIndex = new Map<string, number>();
  const rules: SarifRule[] = [];

  const registerRule = (finding: Finding): SarifRule => {
    const existing = rules[ruleIndex.get(finding.ruleId) ?? -1];
    if (existing) {
      // Keep the strongest configuration seen for this rule.
      if (SEVERITY_RANK[finding.severity] > Number(existing.properties['security-severity'])) {
        existing.properties['security-severity'] = finding.cvssScore.toFixed(1);
      }
      if (levelFor(finding) === 'error') existing.defaultConfiguration.level = 'error';
      return existing;
    }

    const rule: SarifRule = {
      id: finding.ruleId,
      name: ruleName(finding.ruleId),
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.remediation },
      helpUri: helpUri(finding.cwe),
      defaultConfiguration: { level: levelFor(finding) },
      properties: {
        tags: ['security', finding.cwe],
        precision: finding.status === 'needs_human_review' ? 'medium' : 'high',
        'security-severity': finding.cvssScore.toFixed(1),
      },
    };
    ruleIndex.set(finding.ruleId, rules.length);
    rules.push(rule);
    return rule;
  };

  const results: SarifResult[] = result.findings.map((finding) => {
    registerRule(finding);
    const sarifResult: SarifResult = {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndex.get(finding.ruleId)!,
      level: levelFor(finding),
      message: {
        text: `${finding.title} — ${finding.evidence.join(' ')}`.trim(),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.filePath, uriBaseId: '%SRCROOT%' },
            region: { startLine: finding.startLine, endLine: Math.max(finding.startLine, finding.endLine) },
          },
          message: { text: `${finding.symbolName} (${finding.cwe})` },
        },
      ],
      partialFingerprints: {
        proofgateFindingId: finding.id,
        proofgateAstHash: finding.astHash,
      },
      properties: {
        cwe: finding.cwe,
        severity: finding.severity,
        cvssScore: finding.cvssScore,
        cvssVector: finding.cvssVector,
        status: finding.status,
        gateAction: finding.gateAction,
        symbolName: finding.symbolName,
        attackPath: finding.attackPath,
        evidence: finding.evidence,
        remediation: finding.remediation,
        ...(finding.routeId ? { routeId: finding.routeId } : {}),
        ...(finding.sinkType ? { sinkType: finding.sinkType } : {}),
        ...(finding.decisionId ? { decisionId: finding.decisionId } : {}),
      },
    };

    if (finding.gateAction === 'PASS' && finding.decisionId) {
      sarifResult.suppressions = [
        {
          kind: 'external',
          justification: `suppressed by ProofGate decision ${finding.decisionId}`,
        },
      ];
      sarifResult.level = 'note';
    }

    return sarifResult;
  });

  rules.sort((a, b) => a.id.localeCompare(b.id));
  // Re-index after sorting so `ruleIndex` stays valid.
  const order = new Map(rules.map((rule, index) => [rule.id, index]));
  for (const sarifResult of results) {
    sarifResult.ruleIndex = order.get(sarifResult.ruleId) ?? sarifResult.ruleIndex;
  }

  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            organization: TOOL_ORG,
            version: TOOL_VERSION,
            informationUri: TOOL_INFORMATION_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: result.warnings.map((warning) => ({
              level: 'warning' as SarifLevel,
              message: { text: warning },
            })),
          },
        ],
        results,
        properties: {
          gateStatus: result.gateStatus,
          gateReason: result.gateReason,
          mode: result.mode,
          filesTotal: result.filesTotal,
          filesRead: result.filesRead,
          routesScanned: result.routesScanned,
          counts: result.counts,
          cacheHits: result.cacheHits,
          cacheMisses: result.cacheMisses,
        },
      },
    ],
  };
}

/** SARIF as a pretty-printed JSON string (stable key order). */
export function toSarifJson(result: ScanResult): string {
  return `${JSON.stringify(toSarif(result), null, 2)}\n`;
}
