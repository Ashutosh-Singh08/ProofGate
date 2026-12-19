-- ProofGate cloud plane — initial schema (milestone 7).
--
-- Idempotent by construction (`IF NOT EXISTS` everywhere) so re-running the
-- migration runner is a no-op, and tracked in `schema_migrations` by
-- `src/db/migrate.ts`.
--
-- `scans` and `findings` are range-partitioned on `created_at`: a default
-- partition catches everything, and `proofgate_create_monthly_partition()`
-- adds monthly partitions ahead of time. Partitioned tables cannot carry a
-- primary key that omits the partition key, hence `PRIMARY KEY (id, created_at)`;
-- `findings.scan_id` therefore has no foreign key (it is indexed instead).
--
-- Every `created_at`/`updated_at` default truncates to milliseconds so the
-- value survives the JavaScript `Date` round-trip exactly; keyset pagination
-- (`(created_at, id) < (cursor.createdAt, cursor.id)`) is only stable when the
-- stored timestamp and the cursor have the same precision.

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_id BIGINT UNIQUE NOT NULL,
  username TEXT NOT NULL,
  avatar_url TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now())
);

CREATE TABLE IF NOT EXISTS repositories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_repo_id BIGINT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  default_branch TEXT,
  is_private BOOLEAN NOT NULL DEFAULT false,
  installation_id BIGINT,
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now())
);

CREATE INDEX IF NOT EXISTS idx_repositories_keyset ON repositories (created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS repo_members (
  repo_id UUID NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('admin', 'reviewer', 'viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  PRIMARY KEY (repo_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_repo_members_user ON repo_members (user_id, repo_id);

-- ---------------------------------------------------------------- scans ---

CREATE TABLE IF NOT EXISTS scans (
  id UUID NOT NULL DEFAULT gen_random_uuid(),
  repo_id UUID NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
  pr_number INTEGER,
  commit_sha TEXT NOT NULL,
  base_sha TEXT,
  head_ref TEXT,
  base_ref TEXT,
  trigger_type TEXT NOT NULL CHECK (trigger_type IN ('pull_request', 'manual', 'installation')),
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed', 'superseded')),
  gate_status TEXT NOT NULL DEFAULT 'ERROR' CHECK (gate_status IN ('BLOCK', 'WARN', 'PASS', 'ERROR')),
  gate_reason TEXT,
  mode TEXT,
  duration_ms INTEGER,
  files_total INTEGER,
  files_read INTEGER,
  routes_scanned INTEGER,
  count_block INTEGER NOT NULL DEFAULT 0,
  count_warn INTEGER NOT NULL DEFAULT 0,
  count_pass INTEGER NOT NULL DEFAULT 0,
  warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  completed_at TIMESTAMPTZ,
  PRIMARY KEY (id, created_at),
  UNIQUE (repo_id, commit_sha, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE IF NOT EXISTS scans_default PARTITION OF scans DEFAULT;

CREATE INDEX IF NOT EXISTS idx_scans_keyset ON scans (repo_id, created_at DESC, id DESC);

-- ------------------------------------------------------------- findings ---

CREATE TABLE IF NOT EXISTS findings (
  id TEXT NOT NULL,
  scan_id UUID NOT NULL,
  repo_id UUID NOT NULL,
  rule_id TEXT NOT NULL,
  cwe TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
  cvss_score NUMERIC(4, 1) NOT NULL,
  cvss_vector TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('newly_introduced', 'pre_existing_relevant', 'pre_existing_unrelated', 'needs_human_review')
  ),
  file_path TEXT NOT NULL,
  start_line INTEGER NOT NULL,
  end_line INTEGER NOT NULL,
  symbol_name TEXT NOT NULL DEFAULT '',
  ast_hash TEXT NOT NULL DEFAULT '',
  gate_action TEXT NOT NULL CHECK (gate_action IN ('BLOCK', 'WARN', 'PASS')),
  sink_type TEXT,
  route_id TEXT,
  remediation TEXT NOT NULL DEFAULT '',
  decision_id TEXT,
  attack_path_jsonb JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence_jsonb JSONB NOT NULL DEFAULT '[]'::jsonb,
  context_trace_jsonb JSONB NOT NULL DEFAULT '[]'::jsonb,
  verification_status TEXT,
  patch_diff TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE IF NOT EXISTS findings_default PARTITION OF findings DEFAULT;

CREATE INDEX IF NOT EXISTS idx_findings_scan_severity_status ON findings (scan_id, severity, status);
CREATE INDEX IF NOT EXISTS idx_findings_attack_path_gin ON findings USING GIN (attack_path_jsonb);
CREATE INDEX IF NOT EXISTS idx_findings_repo_created ON findings (repo_id, created_at DESC);

-- ------------------------------------------------------------ decisions ---

CREATE TABLE IF NOT EXISTS decisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  repo_id UUID NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
  rule_cwe TEXT NOT NULL,
  file_path TEXT NOT NULL,
  symbol_name TEXT NOT NULL DEFAULT '',
  ast_hash TEXT NOT NULL DEFAULT '',
  decision_type TEXT NOT NULL CHECK (decision_type IN ('suppress', 'false_positive', 'accepted_risk', 'fixed')),
  rationale TEXT NOT NULL,
  decided_by TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'suspended_drift', 'expired', 'revoked')),
  drift_reason TEXT,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now())
);

CREATE INDEX IF NOT EXISTS idx_decisions_repo_ast_status ON decisions (repo_id, ast_hash, status);
CREATE INDEX IF NOT EXISTS idx_decisions_repo_status ON decisions (repo_id, status, created_at DESC);

-- ------------------------------------------------------------- outbox ----

CREATE TABLE IF NOT EXISTS outbox_events (
  id BIGSERIAL PRIMARY KEY,
  aggregate_id TEXT NOT NULL,
  event_type TEXT NOT NULL CHECK (event_type IN ('pr_comment', 'check_run', 'sarif_upload', 'decision_sync')),
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'done', 'dead')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now())
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_events (next_retry_at) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_outbox_aggregate ON outbox_events (aggregate_id, event_type);

-- -------------------------------------------------------- verifications ---

CREATE TABLE IF NOT EXISTS verifications (
  job_id UUID PRIMARY KEY,
  scan_id UUID NOT NULL,
  finding_id TEXT NOT NULL,
  repo_id UUID NOT NULL REFERENCES repositories (id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0,
  summary TEXT,
  patch_diff TEXT,
  exploit_test TEXT,
  logs JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now()),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', now())
);

CREATE INDEX IF NOT EXISTS idx_verifications_finding ON verifications (finding_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_verifications_repo_created ON verifications (repo_id, created_at DESC);

-- ------------------------------------------------------ partition helper --

CREATE OR REPLACE FUNCTION proofgate_create_monthly_partition(parent_table TEXT, month_start DATE)
RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
  partition_name TEXT;
  month_end DATE;
BEGIN
  month_end := (month_start + INTERVAL '1 month')::date;
  partition_name := format('%s_%s', parent_table, to_char(month_start, 'YYYY_MM'));

  IF to_regclass(format('%I', partition_name)) IS NOT NULL THEN
    RETURN partition_name;
  END IF;

  EXECUTE format(
    'CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
    partition_name,
    parent_table,
    month_start,
    month_end
  );

  RETURN partition_name;
END;
$$;

-- Pre-create the current and the next month so a fresh install never relies on
-- the default partition alone.
SELECT proofgate_create_monthly_partition('scans', date_trunc('month', now() AT TIME ZONE 'UTC')::date);
SELECT proofgate_create_monthly_partition('scans', (date_trunc('month', now() AT TIME ZONE 'UTC') + INTERVAL '1 month')::date);
SELECT proofgate_create_monthly_partition('findings', date_trunc('month', now() AT TIME ZONE 'UTC')::date);
SELECT proofgate_create_monthly_partition('findings', (date_trunc('month', now() AT TIME ZONE 'UTC') + INTERVAL '1 month')::date);
