-- Nightlamp v2 core schema: projects, scans, evidence, findings, and finding_evidence links.

CREATE TABLE IF NOT EXISTS projects (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  url text,
  repo_url text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scans (
  id uuid PRIMARY KEY,
  project_id uuid REFERENCES projects(id) ON DELETE SET NULL,
  status text NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
  overall_status text CHECK (overall_status IN ('healthy', 'warning', 'critical', 'incomplete')),
  url text,
  repo_url text,
  logs text NOT NULL DEFAULT '',
  ai_available boolean NOT NULL DEFAULT false,
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  completed_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);

CREATE TABLE IF NOT EXISTS evidence (
  id uuid PRIMARY KEY,
  scan_id uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  collector text NOT NULL CHECK (collector IN ('dependency', 'http_tls', 'logs', 'repo_config')),
  status text NOT NULL CHECK (status IN ('checked', 'not_checked', 'error')),
  summary text NOT NULL,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_evidence_scan_id ON evidence (scan_id);

CREATE TABLE IF NOT EXISTS findings (
  id uuid PRIMARY KEY,
  scan_id uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  rule_id text NOT NULL,
  issue_type text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
  title text NOT NULL,
  explanation text NOT NULL,
  remediation jsonb NOT NULL DEFAULT '[]'::jsonb,
  ai_generated boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings (scan_id);

CREATE TABLE IF NOT EXISTS finding_evidence (
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  evidence_id uuid NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
  PRIMARY KEY (finding_id, evidence_id)
);
