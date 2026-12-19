import type { QueryResultRow } from 'pg';
import type { Queryable } from '../db/pool';
import type { TrendDTO } from '../stores/types';
import { toFloat, toInt } from './mappers';

interface DayRow extends QueryResultRow {
  day: string | Date;
  block: number | string;
  warn: number | string;
  pass: number | string;
}

interface LatencyRow extends QueryResultRow {
  p50: string | number | null;
  p95: string | number | null;
  count: number | string;
}

interface CweRow extends QueryResultRow {
  cwe: string;
  count: number | string;
}

interface VerificationRow extends QueryResultRow {
  verified: number | string;
  type_and_rescan: number | string;
  rejected: number | string;
  failed_to_reproduce: number | string;
  total: number | string;
}

function dayString(value: string | Date): string {
  if (value instanceof Date) return value.toISOString().slice(0, 10);
  return String(value).slice(0, 10);
}

export async function getTrends(db: Queryable, repoId: string, days: number): Promise<TrendDTO> {
  const [perDay, latency, cwe, verification] = await Promise.all([
    db.query<DayRow>(
      `SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
              count(*) FILTER (WHERE gate_status = 'BLOCK')::int AS block,
              count(*) FILTER (WHERE gate_status = 'WARN')::int AS warn,
              count(*) FILTER (WHERE gate_status = 'PASS')::int AS pass
         FROM scans
        WHERE repo_id = $1
          AND status = 'completed'
          AND created_at >= now() - ($2::bigint * INTERVAL '1 day')
        GROUP BY 1
        ORDER BY 1 ASC`,
      [repoId, days],
    ),
    db.query<LatencyRow>(
      `SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms)::float8 AS p50,
              percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms)::float8 AS p95,
              count(*)::int AS count
         FROM scans
        WHERE repo_id = $1
          AND status = 'completed'
          AND duration_ms IS NOT NULL
          AND created_at >= now() - ($2::bigint * INTERVAL '1 day')`,
      [repoId, days],
    ),
    db.query<CweRow>(
      `SELECT cwe, count(*)::int AS count
         FROM findings
        WHERE repo_id = $1
          AND created_at >= now() - ($2::bigint * INTERVAL '1 day')
        GROUP BY cwe
        ORDER BY count DESC, cwe ASC
        LIMIT 20`,
      [repoId, days],
    ),
    db.query<VerificationRow>(
      `SELECT count(*) FILTER (WHERE verification_status = 'VERIFIED')::int AS verified,
              count(*) FILTER (WHERE verification_status = 'TYPE_AND_RESCAN_VERIFIED')::int AS type_and_rescan,
              count(*) FILTER (WHERE verification_status = 'REJECTED')::int AS rejected,
              count(*) FILTER (WHERE verification_status = 'FAILED_TO_REPRODUCE')::int AS failed_to_reproduce,
              count(*) FILTER (WHERE verification_status IS NOT NULL)::int AS total
         FROM findings
        WHERE repo_id = $1
          AND created_at >= now() - ($2::bigint * INTERVAL '1 day')`,
      [repoId, days],
    ),
  ]);

  const latencyRow = latency.rows[0];
  const verificationRow = verification.rows[0];
  const verified = toInt(verificationRow?.verified ?? 0);
  const typeAndRescan = toInt(verificationRow?.type_and_rescan ?? 0);
  const total = toInt(verificationRow?.total ?? 0);

  return {
    scansPerDay: perDay.rows.map((row) => ({
      day: dayString(row.day),
      block: toInt(row.block),
      warn: toInt(row.warn),
      pass: toInt(row.pass),
    })),
    latency: {
      p50: latencyRow?.p50 === null || latencyRow?.p50 === undefined ? 0 : toFloat(latencyRow.p50),
      p95: latencyRow?.p95 === null || latencyRow?.p95 === undefined ? 0 : toFloat(latencyRow.p95),
      count: toInt(latencyRow?.count ?? 0),
    },
    cweDistribution: cwe.rows.map((row) => ({ cwe: row.cwe, count: toInt(row.count) })),
    verification: {
      verified,
      typeAndRescan,
      rejected: toInt(verificationRow?.rejected ?? 0),
      failedToReproduce: toInt(verificationRow?.failed_to_reproduce ?? 0),
      passRate: total === 0 ? 0 : Number(((verified + typeAndRescan) / total).toFixed(4)),
    },
  };
}
