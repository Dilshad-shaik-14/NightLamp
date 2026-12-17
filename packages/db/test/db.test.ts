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
  hashRateLimitKey,
  PostgresRateLimiter,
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

  const migrationFiles = (await fs.readdir(migrationsDir)).filter((f) => f.endsWith(".sql")).sort();
  const fakePool = {
    async query<T>(sql: string) {
      if (sql.includes("SELECT id FROM schema_migrations")) {
        return {
          rows: migrationFiles.map((id) => ({ id })) as T[],
          rowCount: migrationFiles.length,
        };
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

test("ScanRepository.getScanReport expires stuck scans over 120s while keeping 75s scans running", async () => {
  const recentRunningRow = {
    id: randomUUID(),
    project_id: null,
    status: "running",
    overall_status: null,
    url: "https://example.com",
    repo_url: null,
    ai_available: false,
    error: null,
    created_at: new Date(Date.now() - 80_000).toISOString(),
    started_at: new Date(Date.now() - 75_000).toISOString(),
    completed_at: null,
  };

  let updateCalledForRecent = false;
  const recentPool = {
    async query<T>(sql: string) {
      if (sql.includes("UPDATE scans")) {
        updateCalledForRecent = true;
      }
      if (sql.includes("FROM scans WHERE id")) {
        return { rows: [recentRunningRow] as unknown as T[], rowCount: 1 };
      }
      return { rows: [] as T[], rowCount: 0 };
    },
    async connect() {
      throw new Error("not used");
    },
    async end() {},
  };

  const recentRepo = new ScanRepository(recentPool);
  const recentReport = await recentRepo.getScanReport(recentRunningRow.id);
  assert.ok(recentReport);
  assert.equal(recentReport.scan.status, "running");
  assert.equal(updateCalledForRecent, false);

  const staleScanId = randomUUID();
  const staleRunningRow = {
    id: staleScanId,
    project_id: null,
    status: "running",
    overall_status: null,
    url: "https://example.com",
    repo_url: null,
    ai_available: false,
    error: null,
    created_at: new Date(Date.now() - 130_000).toISOString(),
    started_at: new Date(Date.now() - 125_000).toISOString(),
    completed_at: null,
  };
  const expiredRow = {
    ...staleRunningRow,
    status: "failed",
    error: "Scan timed out before finishing.",
    completed_at: new Date().toISOString(),
  };

  let updateSql = "";
  const stalePool = {
    async query<T>(sql: string) {
      if (sql.includes("UPDATE scans")) {
        updateSql = sql;
        return { rows: [expiredRow] as unknown as T[], rowCount: 1 };
      }
      if (sql.includes("FROM scans WHERE id")) {
        return { rows: [staleRunningRow] as unknown as T[], rowCount: 1 };
      }
      return { rows: [] as T[], rowCount: 0 };
    },
    async connect() {
      throw new Error("not used");
    },
    async end() {},
  };

  const staleRepo = new ScanRepository(stalePool);
  const staleReport = await staleRepo.getScanReport(staleScanId);
  assert.ok(staleReport);
  assert.match(updateSql, /status IN \('queued', 'running'\)/);
  assert.equal(staleReport.scan.status, "failed");
  assert.equal(staleReport.scan.error, "Scan timed out before finishing.");
});

test("ScanRepository prevents failed scans from flipping to completed and locks terminal writes", async () => {
  const queries: string[] = [];
  const client: DbClient = {
    async query<T>(sql: string) {
      queries.push(sql);
      if (sql.includes("UPDATE scans") && sql.includes("status = 'completed'")) {
        return { rows: [] as T[], rowCount: 0 };
      }
      return { rows: [] as T[], rowCount: 1 };
    },
  };
  const pool = {
    async query<T>(sql: string) {
      queries.push(sql);
      return { rows: [] as T[], rowCount: 0 };
    },
    async connect() {
      return { ...client, release() {} };
    },
    async end() {},
  };

  const repo = new ScanRepository(pool);
  await repo.markScanRunning(randomUUID());
  await repo.markScanFailed(randomUUID(), "boom");

  const runningUpdate = queries.find((q) => q.includes("status = 'running'"));
  const failedUpdate = queries.find((q) => q.includes("status = 'failed'"));
  assert.match(runningUpdate ?? "", /status = 'queued'/);
  assert.match(failedUpdate ?? "", /status IN \('queued', 'running'\)/);

  await assert.rejects(
    () =>
      repo.saveScanResults({
        scanId: randomUUID(),
        overallStatus: "healthy",
        aiAvailable: false,
        evidence: [],
        findings: [],
      }),
    /terminal state/i
  );
  assert.ok(queries.includes("ROLLBACK"));
});

test("002_rate_limits.sql defines rate_limits keyed by hashed IP without raw IP columns", async () => {
  const sql = await fs.readFile(path.join(migrationsDir, "002_rate_limits.sql"), "utf8");
  assert.match(sql, /CREATE TABLE IF NOT EXISTS rate_limits\b/);
  assert.match(sql, /\bkey_hash text PRIMARY KEY\b/);
  assert.match(sql, /\bhit_count integer\b/);
  assert.match(sql, /\breset_at timestamptz\b/);
  assert.doesNotMatch(sql, /\braw_ip\b|\bip_address\b/i);
});

test("PostgresRateLimiter stores HMAC-SHA256 keyed hash of IP and never passes raw IP to SQL", async () => {
  const rawIp = "203.0.113.42";
  const secretA = "rate-secret-a";
  const secretB = "rate-secret-b";
  const hashA = hashRateLimitKey(rawIp, secretA);
  const hashB = hashRateLimitKey(rawIp, secretB);
  assert.notEqual(hashA, hashB);
  assert.doesNotMatch(hashA, /203\.0\.113\.42/);

  let nowMs = 1_700_000_000_000;
  const rows = new Map<string, { hit_count: number; reset_at: string }>();
  const capturedParams: unknown[][] = [];

  const fakePool = {
    async query<T>(_sql: string, params: unknown[] = []) {
      capturedParams.push(params);
      const keyHash = String(params[0]);
      const nextResetIso = String(params[1]);
      const nowIso = String(params[2]);
      const existing = rows.get(keyHash);
      if (!existing || existing.reset_at <= nowIso) {
        const updated = { hit_count: 1, reset_at: nextResetIso };
        rows.set(keyHash, updated);
        return { rows: [updated] as unknown as T[], rowCount: 1 };
      }
      const updated = { hit_count: existing.hit_count + 1, reset_at: existing.reset_at };
      rows.set(keyHash, updated);
      return { rows: [updated] as unknown as T[], rowCount: 1 };
    },
  };

  const limiter = new PostgresRateLimiter(fakePool, {
    secret: secretA,
    nowFn: () => nowMs,
  });

  const first = await limiter.consume(rawIp, 60_000);
  const second = await limiter.consume(rawIp, 60_000);
  assert.equal(first.totalHits, 1);
  assert.equal(second.totalHits, 2);
  assert.equal(rows.has(rawIp), false);
  assert.equal(rows.has(hashA), true);
  for (const params of capturedParams) {
    assert.equal(params.join(" ").includes(rawIp), false);
  }

  nowMs += 61_000;
  const afterExpiry = await limiter.consume(rawIp, 60_000);
  assert.equal(afterExpiry.totalHits, 1);
});

const liveDbUrl = process.env.DATABASE_URL?.trim();
test(
  "Live PostgreSQL integration: shared rate_limits enforces quota across instances with hashed IP",
  { skip: !liveDbUrl },
  async () => {
    const pool = new Pool({ connectionString: liveDbUrl });
    const rawIp = `198.51.100.${Math.floor(Math.random() * 200) + 1}`;
    const secret = `test-secret-${randomUUID()}`;
    const expectedHash = hashRateLimitKey(rawIp, secret);
    try {
      await runMigrations(pool, migrationsDir);
      const limiterA = new PostgresRateLimiter(pool, { secret });
      const limiterB = new PostgresRateLimiter(pool, { secret });

      const hit1 = await limiterA.consume(rawIp, 60_000);
      const hit2 = await limiterB.consume(rawIp, 60_000);
      const hit3 = await limiterA.consume(rawIp, 60_000);
      assert.equal(hit1.totalHits, 1);
      assert.equal(hit2.totalHits, 2);
      assert.equal(hit3.totalHits, 3);

      const stored = await pool.query<{ key_hash: string; hit_count: number }>(
        "SELECT key_hash, hit_count FROM rate_limits WHERE key_hash = $1",
        [expectedHash]
      );
      assert.equal(stored.rows.length, 1);
      assert.equal(stored.rows[0].hit_count, 3);

      const rawLookup = await pool.query<{ key_hash: string }>(
        "SELECT key_hash FROM rate_limits WHERE key_hash = $1",
        [rawIp]
      );
      assert.equal(rawLookup.rows.length, 0);
    } finally {
      await pool.query("DELETE FROM rate_limits WHERE key_hash = $1", [expectedHash]).catch(() => {});
      await pool.end();
    }
  }
);
test(
  "Live PostgreSQL integration: timed-out scan cannot flip back to completed",
  { skip: !liveDbUrl },
  async () => {
    const pool = new Pool({ connectionString: liveDbUrl });
    let scanId: string | null = null;
    try {
      await runMigrations(pool, migrationsDir);
      const repo = new ScanRepository(pool);
      const created = await repo.createScan({
        url: "https://example.com",
        repoUrl: null,
        logs: "",
      });
      scanId = created.id;

      await pool.query(
        "UPDATE scans SET status = 'running', started_at = now() - interval '130 seconds' WHERE id = $1",
        [scanId]
      );

      const timedOutReport = await repo.getScanReport(scanId);
      assert.ok(timedOutReport);
      assert.equal(timedOutReport.scan.status, "failed");
      assert.match(timedOutReport.scan.error ?? "", /timed out/i);

      await assert.rejects(
        () =>
          repo.saveScanResults({
            scanId: scanId!,
            overallStatus: "healthy",
            aiAvailable: false,
            evidence: [
              {
                id: randomUUID(),
                collector: "http_tls",
                status: "checked",
                summary: "Late completion attempt",
                data: {},
              },
            ],
            findings: [],
          }),
        /terminal state/i
      );

      await repo.markScanRunning(scanId);
      const finalReport = await repo.getScanReport(scanId);
      assert.ok(finalReport);
      assert.equal(finalReport.scan.status, "failed");
      assert.equal(finalReport.evidence.length, 0);
    } finally {
      if (scanId) {
        await pool.query("DELETE FROM scans WHERE id = $1", [scanId]).catch(() => {});
      }
      await pool.end();
    }
  }
);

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

      await repo.markScanFailed(created.id, "late failure after completion");
      const afterFailedAttempt = await repo.getScanReport(created.id);
      assert.ok(afterFailedAttempt);
      assert.equal(afterFailedAttempt.scan.status, "completed");
      assert.equal(afterFailedAttempt.scan.error, null);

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
