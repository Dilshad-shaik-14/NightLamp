import { randomUUID } from "node:crypto";
import {
  redactLogText,
  redactUrlSecrets,
  type DraftFinding,
  type Evidence,
  type EvidenceRecord,
  type Finding,
  type OverallStatus,
  type Scan,
  type ScanReport,
  type ScanStatus,
} from "@nightlamp/shared";
import type { DbClient, DbPool } from "./migrate.js";

interface ScanRow extends Record<string, unknown> {
  id: string;
  project_id: string | null;
  status: ScanStatus;
  overall_status: OverallStatus | null;
  url: string | null;
  repo_url: string | null;
  ai_available: boolean;
  error: string | null;
  created_at: Date | string;
  started_at: Date | string | null;
  completed_at: Date | string | null;
}

interface EvidenceRow extends Record<string, unknown> {
  id: string;
  scan_id: string;
  collector: Evidence["collector"];
  status: Evidence["status"];
  summary: string;
  data: Record<string, unknown>;
  created_at: Date | string;
}

interface FindingRow extends Record<string, unknown> {
  id: string;
  scan_id: string;
  rule_id: string;
  issue_type: Finding["issueType"];
  severity: Finding["severity"];
  title: string;
  explanation: string;
  remediation: string[];
  ai_generated: boolean;
  created_at: Date | string;
  evidence_ids: string[] | null;
}

function toIso(value: Date | string | null): string | null {
  if (!value) return null;
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function mapScanRow(row: ScanRow): Scan {
  return {
    id: row.id,
    projectId: row.project_id,
    status: row.status,
    overallStatus: row.overall_status,
    url: redactUrlSecrets(row.url),
    repoUrl: redactUrlSecrets(row.repo_url),
    aiAvailable: row.ai_available,
    error: row.error,
    createdAt: toIso(row.created_at)!,
    startedAt: toIso(row.started_at),
    completedAt: toIso(row.completed_at),
  };
}

export interface CreateScanParams {
  projectId?: string | null;
  url: string | null;
  repoUrl: string | null;
  logs: string;
}

export interface PersistedFindingInput extends DraftFinding {
  explanation?: string;
  remediation?: string[];
  aiGenerated?: boolean;
}

export interface SaveScanResultsParams {
  scanId: string;
  overallStatus: OverallStatus;
  aiAvailable: boolean;
  evidence: EvidenceRecord[];
  findings: PersistedFindingInput[];
}

export const DEFAULT_STALE_SCAN_TIMEOUT_MS = 120_000;
export const STALE_SCAN_TIMEOUT_ERROR = "Scan timed out before finishing.";

export class ScanStateConflictError extends Error {
  constructor(scanId: string) {
    super(`Scan '${scanId}' is already in a terminal state.`);
    this.name = "ScanStateConflictError";
  }
}

export interface GetScanReportOptions {
  staleTimeoutMs?: number;
  nowFn?: () => number;
}

export class ScanRepository {
  constructor(private readonly pool: Pick<DbPool, "query" | "connect">) {}

  async createScan(params: CreateScanParams): Promise<Scan> {
    const id = randomUUID();
    const safeUrl = redactUrlSecrets(params.url);
    const safeRepoUrl = redactUrlSecrets(params.repoUrl);
    const safeLogs = redactLogText(params.logs ?? "");
    const res = await this.pool.query<ScanRow>(
      `INSERT INTO scans (id, project_id, status, url, repo_url, logs)
       VALUES ($1, $2, 'queued', $3, $4, $5)
       RETURNING id, project_id, status, overall_status, url, repo_url, ai_available, error, created_at, started_at, completed_at`,
      [id, params.projectId ?? null, safeUrl, safeRepoUrl, safeLogs]
    );
    return mapScanRow(res.rows[0]);
  }

  async getScanInput(scanId: string): Promise<{
    scanId: string;
    url: string | null;
    repoUrl: string | null;
    logs: string;
  } | null> {
    const res = await this.pool.query<{
      id: string;
      url: string | null;
      repo_url: string | null;
      logs: string;
    }>("SELECT id, url, repo_url, logs FROM scans WHERE id = $1", [scanId]);

    if (res.rows.length === 0) return null;
    const row = res.rows[0];
    return {
      scanId: row.id,
      url: row.url,
      repoUrl: row.repo_url,
      logs: row.logs,
    };
  }

  async markScanRunning(scanId: string): Promise<void> {
    await this.pool.query(
      "UPDATE scans SET status = 'running', started_at = now() WHERE id = $1 AND status = 'queued'",
      [scanId]
    );
  }

  async markScanFailed(scanId: string, errorMessage: string): Promise<void> {
    await this.pool.query(
      "UPDATE scans SET status = 'failed', error = $2, completed_at = now() WHERE id = $1 AND status IN ('queued', 'running')",
      [scanId, errorMessage]
    );
  }

  async saveScanResults(params: SaveScanResultsParams): Promise<void> {
    for (const finding of params.findings) {
      if (!finding.evidenceIds || finding.evidenceIds.length === 0) {
        throw new Error(`Finding '${finding.ruleId}' must link to at least one evidence row.`);
      }
    }

    const client = await this.pool.connect();
    try {
      await (client as DbClient).query("BEGIN");

      const lockRes = await client.query<{ id: string }>(
        `UPDATE scans
         SET status = 'completed', overall_status = $2, ai_available = $3, completed_at = now()
         WHERE id = $1 AND status IN ('queued', 'running')
         RETURNING id`,
        [params.scanId, params.overallStatus, params.aiAvailable]
      );
      if ((lockRes.rowCount ?? lockRes.rows.length) === 0) {
        throw new ScanStateConflictError(params.scanId);
      }

      for (const item of params.evidence) {
        await client.query(
          `INSERT INTO evidence (id, scan_id, collector, status, summary, data)
           VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
          [item.id, params.scanId, item.collector, item.status, item.summary, JSON.stringify(item.data)]
        );
      }

      for (const finding of params.findings) {
        const findingId = randomUUID();
        const explanation = finding.explanation ?? finding.templateExplanation;
        const remediation = finding.remediation ?? finding.templateRemediation;
        const aiGenerated = finding.aiGenerated ?? false;

        await client.query(
          `INSERT INTO findings (id, scan_id, rule_id, issue_type, severity, title, explanation, remediation, ai_generated)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)`,
          [
            findingId,
            params.scanId,
            finding.ruleId,
            finding.issueType,
            finding.severity,
            finding.title,
            explanation,
            JSON.stringify(remediation),
            aiGenerated,
          ]
        );

        for (const evidenceId of finding.evidenceIds) {
          await client.query(
            "INSERT INTO finding_evidence (finding_id, evidence_id) VALUES ($1, $2)",
            [findingId, evidenceId]
          );
        }
      }

      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  async listRecentScans(limit = 20): Promise<Scan[]> {
    const safeLimit = Math.max(1, Math.min(50, Math.floor(limit)));
    const res = await this.pool.query<ScanRow>(
      `SELECT id, project_id, status, overall_status, url, repo_url, ai_available, error, created_at, started_at, completed_at
       FROM scans ORDER BY created_at DESC LIMIT $1`,
      [safeLimit]
    );
    return res.rows.map(mapScanRow);
  }

  async getScanReport(scanId: string, options: GetScanReportOptions = {}): Promise<ScanReport | null> {
    const scanRes = await this.pool.query<ScanRow>(
      `SELECT id, project_id, status, overall_status, url, repo_url, ai_available, error, created_at, started_at, completed_at
       FROM scans WHERE id = $1`,
      [scanId]
    );
    if (scanRes.rows.length === 0) return null;

    let scanRow = scanRes.rows[0];
    if (scanRow.status === "queued" || scanRow.status === "running") {
      const staleTimeoutMs = options.staleTimeoutMs ?? DEFAULT_STALE_SCAN_TIMEOUT_MS;
      const nowMs = (options.nowFn ?? Date.now)();
      const refIso = scanRow.started_at ?? scanRow.created_at;
      const refMs = Date.parse(String(refIso));
      if (Number.isFinite(refMs) && nowMs - refMs >= staleTimeoutMs) {
        const expiredRes = await this.pool.query<ScanRow>(
          `UPDATE scans
           SET status = 'failed', error = $2, completed_at = now()
           WHERE id = $1 AND status IN ('queued', 'running')
           RETURNING id, project_id, status, overall_status, url, repo_url, ai_available, error, created_at, started_at, completed_at`,
          [scanId, STALE_SCAN_TIMEOUT_ERROR]
        );
        if (expiredRes.rows.length > 0) {
          scanRow = expiredRes.rows[0];
        } else {
          const refreshedRes = await this.pool.query<ScanRow>(
            `SELECT id, project_id, status, overall_status, url, repo_url, ai_available, error, created_at, started_at, completed_at
             FROM scans WHERE id = $1`,
            [scanId]
          );
          if (refreshedRes.rows.length > 0) {
            scanRow = refreshedRes.rows[0];
          }
        }
      }
    }

    const evidenceRes = await this.pool.query<EvidenceRow>(
      `SELECT id, scan_id, collector, status, summary, data, created_at
       FROM evidence WHERE scan_id = $1 ORDER BY created_at ASC`,
      [scanId]
    );

    const findingsRes = await this.pool.query<FindingRow>(
      `SELECT f.id, f.scan_id, f.rule_id, f.issue_type, f.severity, f.title, f.explanation, f.remediation, f.ai_generated, f.created_at,
              COALESCE(array_agg(fe.evidence_id) FILTER (WHERE fe.evidence_id IS NOT NULL), '{}') AS evidence_ids
       FROM findings f
       LEFT JOIN finding_evidence fe ON fe.finding_id = f.id
       WHERE f.scan_id = $1
       GROUP BY f.id
       ORDER BY f.created_at ASC`,
      [scanId]
    );

    return {
      scan: mapScanRow(scanRow),
      evidence: evidenceRes.rows.map((row) => ({
        id: row.id,
        scanId: row.scan_id,
        collector: row.collector,
        status: row.status,
        summary: row.summary,
        data: row.data,
        createdAt: toIso(row.created_at)!,
      })),
      findings: findingsRes.rows.map((row) => ({
        id: row.id,
        scanId: row.scan_id,
        evidenceIds: row.evidence_ids ?? [],
        ruleId: row.rule_id,
        issueType: row.issue_type,
        severity: row.severity,
        title: row.title,
        explanation: row.explanation,
        remediation: row.remediation,
        aiGenerated: row.ai_generated,
        createdAt: toIso(row.created_at)!,
      })),
    };
  }
}
