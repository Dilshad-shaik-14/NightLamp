import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Pool } from "pg";
import {
  createJobQueue,
  enqueueScanJob,
  redactDatabaseSecret,
  runMigrations,
  ScanRepository,
  type DbClient,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, "../migrations");

test("redactDatabaseSecret strips postgres connection credentials from messages", () => {
  const raw = "Connection error at postgres://user:supersecret@ep-demo.neon.tech/neondb";
  assert.equal(redactDatabaseSecret(raw), "Connection error at postgres://[REDACTED]");
});

test("001_initial.sql defines projects, scans, evidence, findings, and finding_evidence", async () => {
  const sql = await fs.readFile(path.join(migrationsDir, "001_initial.sql"), "utf8");
  for (const table of ["projects", "scans", "evidence", "findings", "finding_evidence"]) {
    assert.match(sql, new RegExp(`CREATE TABLE IF NOT EXISTS ${table}\\b`));
  }
});

test("runMigrations skips already applied migrations and rolls back on SQL failure", async () => {
  const queries: string[] = [];
  let failOnInsert = false;

  const fakeClient: DbClient & { release(): void } = {
    async query<T>(sql: string) {
      queries.push(sql.trim().split(/\s+/)[0].toUpperCase());
      if (failOnInsert && sql.includes("INSERT INTO schema_migrations")) {
        throw new Error("Simulated migration insert error");
      }
      return { rows: [] as T[], rowCount: 0 };
    },
    release() {},
  };

  const fakePool = {
    async query<T>(sql: string) {
      if (sql.includes("SELECT id FROM schema_migrations")) {
        return { rows: [{ id: "001_initial.sql" }] as T[], rowCount: 1 };
      }
      return { rows: [] as T[], rowCount: 0 };
    },
    async connect() {
      return fakeClient;
    },
  };

  const applied = await runMigrations(fakePool, migrationsDir);
  assert.deepEqual(applied, []);

  // Verify transaction rollback on error with an unapplied migration
  failOnInsert = true;
  const unappliedPool = {
    async query<T>() {
      return { rows: [] as T[], rowCount: 0 };
    },
    async connect() {
      return fakeClient;
    },
  };
  await assert.rejects(() => runMigrations(unappliedPool, migrationsDir), /Simulated/);
  assert.ok(queries.includes("ROLLBACK"));
});

test("ScanRepository enforces that every finding links to at least one evidence row", async () => {
  const repo = new ScanRepository({
    async query() {
      return { rows: [], rowCount: 0 };
    },
    async connect() {
      throw new Error("Should not open transaction for invalid finding");
    },
  });

  await assert.rejects(
    () =>
      repo.saveScanResults({
        scanId: "11111111-1111-4111-8111-111111111111",
        overallStatus: "critical",
        aiAvailable: false,
        evidence: [],
        findings: [
          {
            evidenceIds: [],
            ruleId: "rule-no-evidence",
            issueType: "DEPRECATED_DEPENDENCY",
            severity: "critical",
            title: "Unsupported finding",
            templateExplanation: "Should be rejected",
            templateRemediation: ["Fix"],
          },
        ],
      }),
    /must link to at least one evidence row/
  );
});

test("ScanRepository.createScan redacts secrets in logs and URLs before INSERT", async () => {
  let capturedParams: unknown[] = [];
  const fakePool = {
    async query<T>(_sql: string, params: unknown[] = []) {
      capturedParams = params;
      return {
        rows: [
          {
            id: params[0],
            project_id: null,
            status: "queued",
            overall_status: null,
            url: params[2],
            repo_url: params[3],
            ai_available: false,
            error: null,
            created_at: "2026-12-17T00:00:00.000Z",
            started_at: null,
            completed_at: null,
          },
        ] as unknown as T[],
        rowCount: 1,
      };
    },
    async connect() {
      throw new Error("Not used");
    },
  };

  const repo = new ScanRepository(fakePool);
  const scan = await repo.createScan({
    url: "https://user:dbpass123@example.com/hook?token=tok_secret_999&mode=test",
    repoUrl: "https://ghp_SecretToken123456@github.com/acme/app?access_token=abc",
    logs: "Authorization: Bearer supersecretjwtvalue123 email ops@acme.example",
  });

  const savedUrl = String(capturedParams[2]);
  const savedRepoUrl = String(capturedParams[3]);
  const savedLogs = String(capturedParams[4]);

  assert.doesNotMatch(savedUrl, /dbpass123|tok_secret_999/);
  assert.doesNotMatch(savedRepoUrl, /ghp_SecretToken123456|=abc/);
  assert.doesNotMatch(savedLogs, /supersecretjwtvalue123|ops@acme\.example/);
  assert.equal(scan.url, "https://example.com/hook?token=REDACTED&mode=test");
});

const liveDbUrl = process.env.DATABASE_URL?.trim();
test(
  "Live PostgreSQL integration: migrations, ScanRepository, and pg-boss enqueue",
  { skip: !liveDbUrl },
  async () => {
    const pool = new Pool({ connectionString: liveDbUrl });
    const boss = createJobQueue(liveDbUrl!);
    let createdScanId: string | null = null;
    let enqueuedJobId: string | null = null;
    try {
      await runMigrations(pool, migrationsDir);
      const repo = new ScanRepository(pool);
      const created = await repo.createScan({
        url: "https://example.com",
        repoUrl: "https://github.com/org/repo",
        logs: "sample log",
      });
      createdScanId = created.id;
      assert.equal(created.status, "queued");

      const evidenceId = randomUUID();
      await repo.saveScanResults({
        scanId: created.id,
        overallStatus: "warning",
        aiAvailable: false,
        evidence: [
          {
            id: evidenceId,
            collector: "http_tls",
            status: "checked",
            summary: "TLS expires in 14 days",
            data: { daysRemaining: 14 },
          },
        ],
        findings: [
          {
            evidenceIds: [evidenceId],
            ruleId: "tls-expiring-soon",
            issueType: "TLS_EXPIRY_OR_ERROR",
            severity: "warning",
            title: "Certificate expires soon",
            templateExplanation: "TLS certificate expires in 14 days.",
            templateRemediation: ["Renew TLS certificate"],
          },
        ],
      });

      const report = await repo.getScanReport(created.id);
      assert.ok(report);
      assert.equal(report.scan.status, "completed");
      assert.equal(report.evidence.length, 1);
      assert.equal(report.findings.length, 1);
      assert.deepEqual(report.findings[0].evidenceIds, [evidenceId]);

      await boss.start();
      const jobId = await enqueueScanJob(boss, created.id);
      enqueuedJobId = jobId;
      assert.ok(jobId);
    } finally {
      if (enqueuedJobId) {
        await boss.deleteJob("scan.run", enqueuedJobId).catch(() => {});
      }
      await boss.stop({ graceful: false }).catch(() => {});
      if (createdScanId) {
        await pool.query("DELETE FROM scans WHERE id = $1", [createdScanId]).catch(() => {});
      }
      await pool.end();
    }
  }
);
