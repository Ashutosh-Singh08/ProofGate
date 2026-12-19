import type { Finding, VerificationStatus } from '@proofgate/types';
import type { Queryable } from '../db/pool';
import type { FindingRecord } from '../stores/types';
import { mapFinding, type FindingRow } from './mappers';

const FINDING_COLUMNS = `id, scan_id, repo_id, rule_id, cwe, title, severity, cvss_score, cvss_vector, status,
  file_path, start_line, end_line, symbol_name, ast_hash, gate_action, sink_type, route_id, remediation,
  decision_id, attack_path_jsonb, evidence_jsonb, context_trace_jsonb, verification_status, patch_diff, created_at`;

const INSERT_COLUMNS = [
  'id',
  'scan_id',
  'repo_id',
  'rule_id',
  'cwe',
  'title',
  'severity',
  'cvss_score',
  'cvss_vector',
  'status',
  'file_path',
  'start_line',
  'end_line',
  'symbol_name',
  'ast_hash',
  'gate_action',
  'sink_type',
  'route_id',
  'remediation',
  'decision_id',
  'attack_path_jsonb',
  'evidence_jsonb',
  'context_trace_jsonb',
  'created_at',
];

const BATCH_SIZE = 50;

export async function insertFindings(
  db: Queryable,
  scanId: string,
  repoId: string,
  findings: Finding[],
  createdAt?: string,
): Promise<void> {
  if (findings.length === 0) return;

  for (let start = 0; start < findings.length; start += BATCH_SIZE) {
    const batch = findings.slice(start, start + BATCH_SIZE);
    const values: unknown[] = [];
    const tuples: string[] = [];

    batch.forEach((finding, index) => {
      const base = index * INSERT_COLUMNS.length;
      tuples.push(
        `(${INSERT_COLUMNS.map((column, offset) => {
          const placeholder = `$${base + offset + 1}`;
          return column === 'created_at'
            ? `COALESCE(${placeholder}::timestamptz, date_trunc('milliseconds', now()))`
            : placeholder;
        }).join(', ')})`,
      );
      values.push(
        finding.id,
        scanId,
        repoId,
        finding.ruleId,
        finding.cwe,
        finding.title,
        finding.severity,
        finding.cvssScore,
        finding.cvssVector,
        finding.status,
        finding.filePath,
        finding.startLine,
        finding.endLine,
        finding.symbolName,
        finding.astHash,
        finding.gateAction,
        finding.sinkType ?? null,
        finding.routeId ?? null,
        finding.remediation,
        finding.decisionId ?? null,
        JSON.stringify(finding.attackPath),
        JSON.stringify(finding.evidence),
        JSON.stringify(finding.contextTrace),
        createdAt ?? null,
      );
    });

    await db.query(
      `INSERT INTO findings (${INSERT_COLUMNS.join(', ')})
       VALUES ${tuples.join(', ')}
       ON CONFLICT (id, created_at) DO NOTHING`,
      values,
    );
  }
}

export async function listFindingsByScan(db: Queryable, scanId: string): Promise<FindingRecord[]> {
  const result = await db.query<FindingRow>(
    `SELECT ${FINDING_COLUMNS}
       FROM findings
      WHERE scan_id = $1
      ORDER BY created_at DESC, id DESC`,
    [scanId],
  );
  return result.rows.map(mapFinding);
}

export async function getFinding(db: Queryable, findingId: string): Promise<FindingRecord | null> {
  const result = await db.query<FindingRow>(
    `SELECT ${FINDING_COLUMNS}
       FROM findings
      WHERE id = $1
      ORDER BY created_at DESC
      LIMIT 1`,
    [findingId],
  );
  const row = result.rows[0];
  return row ? mapFinding(row) : null;
}

export async function setFindingVerification(
  db: Queryable,
  findingId: string,
  patch: { status: VerificationStatus | null; patchDiff: string | null },
): Promise<FindingRecord | null> {
  const result = await db.query<FindingRow>(
    `UPDATE findings
        SET verification_status = $2, patch_diff = $3
      WHERE id = $1
      RETURNING ${FINDING_COLUMNS}`,
    [findingId, patch.status, patch.patchDiff],
  );
  const row = result.rows[0];
  return row ? mapFinding(row) : null;
}
