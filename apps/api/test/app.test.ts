import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import http from "node:http";
import type { ScanReport } from "@nightlamp/shared";
import {
  createDbPool,
  DEFAULT_MIGRATIONS_DIR,
  hashRateLimitKey,
  PostgresRateLimiter,
  runMigrations,
  ScanRepository,
} from "@nightlamp/db";
import { createDefaultCollectorRegistry } from "@nightlamp/collectors";
import { processScanJob } from "@nightlamp/worker";
import {
  createApiApp,
  createInlineEnqueueScan,
  createServerlessApiApp,
  shouldUseInlineWorker,
  type ApiDependencies,
} from "../src/app.mjs";

function startServer(deps: ApiDependencies = {}) {
  const app = createApiApp(deps);
  return new Promise<{ server: http.Server; baseUrl: string }>((resolve) => {
    const server = http.createServer(app);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        throw new Error("Expected numeric port");
      }
      resolve({ server, baseUrl: `http://127.0.0.1:${address.port}` });
    });
  });
}

const SCAN_ID = "11111111-1111-4111-8111-111111111111";
const NOW = "2026-12-16T12:00:00.000Z";

function makeReport(status: ScanReport["scan"]["status"]): ScanReport {
  return {
    scan: {
      id: SCAN_ID,
      projectId: null,
      status,
      overallStatus: status === "completed" ? "incomplete" : null,
      url: null,
      repoUrl: "https://github.com/org/repo",
      aiAvailable: false,
      error: null,
      createdAt: NOW,
      startedAt: status === "queued" ? null : NOW,
      completedAt: status === "completed" ? NOW : null,
    },
    evidence: [],
    findings: [],
  };
}

test("GET /api/v2/health responds 200 with v2 status", async () => {
  const prevDb = process.env.DATABASE_URL;
  delete process.env.DATABASE_URL;
  const { server, baseUrl } = await startServer();
  try {
    const resWithoutDb = await fetch(`${baseUrl}/api/v2/health`);
    assert.equal(resWithoutDb.status, 200);
    assert.deepEqual(await resWithoutDb.json(), {
      status: "ok",
      version: "2.0.0",
      databaseConfigured: false,
    });

    process.env.DATABASE_URL = "postgres://user:pass@localhost:5432/nightlamp";
    const resWithDb = await fetch(`${baseUrl}/api/v2/health`);
    assert.equal(resWithDb.status, 200);
    assert.deepEqual(await resWithDb.json(), {
      status: "ok",
      version: "2.0.0",
      databaseConfigured: true,
    });
  } finally {
    if (prevDb === undefined) {
      delete process.env.DATABASE_URL;
    } else {
      process.env.DATABASE_URL = prevDb;
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("POST /api/v2/scans creates scan, enqueues job, and returns 202", async () => {
  const enqueued: string[] = [];
  const { server, baseUrl } = await startServer({
    repository: {
      async createScan(params) {
        return {
          ...makeReport("queued").scan,
          url: params.url,
          repoUrl: params.repoUrl,
        };
      },
      async getScanReport() {
        return null;
      },
      async listRecentScans() {
        return [];
      },
    },
    enqueueScan: async (scanId) => {
      enqueued.push(scanId);
      return "job-1";
    },
  });

  try {
    const res = await fetch(`${baseUrl}/api/v2/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
    });
    assert.equal(res.status, 202);
    const body = await res.json();
    assert.deepEqual(body, { scanId: SCAN_ID, status: "queued" });
    assert.deepEqual(enqueued, [SCAN_ID]);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("POST /api/v2/scans redacts logs, url credentials, and query tokens before saving", async () => {
  let savedInput: { url: string | null; repoUrl: string | null; logs: string } | null = null;
  const { server, baseUrl } = await startServer({
    repository: {
      async createScan(params) {
        savedInput = { url: params.url, repoUrl: params.repoUrl, logs: params.logs };
        return {
          ...makeReport("queued").scan,
          url: params.url,
          repoUrl: params.repoUrl,
        };
      },
      async getScanReport() {
        return null;
      },
    },
    enqueueScan: async () => "job-1",
  });

  try {
    const res = await fetch(`${baseUrl}/api/v2/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://admin:pw123@example.com/cb?token=secret_tok&ok=1",
        repoUrl: "https://ghp_mysecret123456@github.com/org/repo?api_key=leak",
        logs: "Stripe key sk_live_secret123456 failed for bob@example.com",
      }),
    });
    assert.equal(res.status, 202);
    assert.ok(savedInput);
    assert.equal(savedInput.url, "https://example.com/cb?token=REDACTED&ok=1");
    assert.equal(savedInput.repoUrl, "https://github.com/org/repo?api_key=REDACTED");
    assert.doesNotMatch(savedInput.logs, /sk_live_secret123456|bob@example\.com/);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("GET /api/v2/scans is disabled (404) while GET /api/v2/scans/:id returns report", async () => {
  const sampleReport = makeReport("completed");

  const { server, baseUrl } = await startServer({
    repository: {
      async createScan() {
        return sampleReport.scan;
      },
      async getScanReport(id) {
        return id === SCAN_ID ? sampleReport : null;
      },
    },
  });

  try {
    const listRes = await fetch(`${baseUrl}/api/v2/scans`);
    assert.equal(listRes.status, 404);

    const badId = await fetch(`${baseUrl}/api/v2/scans/not-a-uuid`);
    assert.equal(badId.status, 400);

    const missing = await fetch(`${baseUrl}/api/v2/scans/99999999-9999-4999-8999-999999999999`);
    assert.equal(missing.status, 404);

    const found = await fetch(`${baseUrl}/api/v2/scans/${SCAN_ID}`);
    assert.equal(found.status, 200);
    const body = await found.json();
    assert.equal(body.scan.id, SCAN_ID);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("GET /api/v2/scans/:id/events streams SSE progress updates until completion", async () => {
  let pollCount = 0;
  const { server, baseUrl } = await startServer({
    ssePollIntervalMs: 20,
    repository: {
      async createScan() {
        return makeReport("queued").scan;
      },
      async listRecentScans() {
        return [];
      },
      async getScanReport() {
        pollCount += 1;
        if (pollCount === 1) return makeReport("queued");
        if (pollCount === 2) return makeReport("running");
        return makeReport("completed");
      },
    },
  });

  try {
    const res = await fetch(`${baseUrl}/api/v2/scans/${SCAN_ID}/events`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type") || "", /text\/event-stream/);
    const streamText = await res.text();
    assert.match(streamText, /"status":"queued"/);
    assert.match(streamText, /"status":"running"/);
    assert.match(streamText, /"status":"completed"/);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("API enforces CORS allow-list, Vercel same-origin, malformed JSON handling, and rate limits", async () => {
  const prevVercel = process.env.VERCEL;
  process.env.VERCEL = "1";

  const enqueued: string[] = [];
  const { server, baseUrl } = await startServer({
    allowedOrigins: ["http://localhost:5173"],
    rateLimitMax: 2,
    rateLimitWindowMs: 60_000,
    trustProxy: 1,
    repository: {
      async createScan(params) {
        return {
          ...makeReport("queued").scan,
          url: params.url,
          repoUrl: params.repoUrl,
        };
      },
      async getScanReport() {
        return null;
      },
      async listRecentScans() {
        return [];
      },
    },
    enqueueScan: async (scanId) => {
      enqueued.push(scanId);
      return "job-1";
    },
  });

  try {
    const blocked = await fetch(`${baseUrl}/api/v2/health`, {
      headers: { Origin: "https://evil.example.com" },
    });
    assert.equal(blocked.status, 403);
    assert.deepEqual(await blocked.json(), { error: "CORS origin not allowed." });

    const host = new URL(baseUrl).host;
    const sameOrigin = await fetch(`${baseUrl}/api/v2/health`, {
      headers: {
        Origin: `http://${host}`,
        "sec-fetch-site": "same-origin",
      },
    });
    assert.equal(sameOrigin.status, 200);

    const malformed = await fetch(`${baseUrl}/api/v2/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{not-json",
    });
    assert.equal(malformed.status, 400);
    assert.deepEqual(await malformed.json(), { error: "Invalid JSON body." });

    for (let i = 0; i < 2; i += 1) {
      const ok = await fetch(`${baseUrl}/api/v2/scans`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": "203.0.113.10",
        },
        body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
      });
      assert.equal(ok.status, 202);
    }

    const throttled = await fetch(`${baseUrl}/api/v2/scans`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "203.0.113.10",
      },
      body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
    });
    assert.equal(throttled.status, 429);
    assert.equal(enqueued.length, 2);
  } finally {
    if (prevVercel === undefined) {
      delete process.env.VERCEL;
    } else {
      process.env.VERCEL = prevVercel;
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("createServerlessApiApp returns health 200 and clean 503 when DATABASE_URL is unset", async () => {
  const prevDb = process.env.DATABASE_URL;
  delete process.env.DATABASE_URL;

  const app = createServerlessApiApp();
  const server = await new Promise<http.Server>((resolve) => {
    const s = http.createServer(app);
    s.listen(0, "127.0.0.1", () => resolve(s));
  });

  try {
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected numeric port");
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const health = await fetch(`${baseUrl}/api/v2/health`);
    assert.equal(health.status, 200);
    const healthJson = (await health.json()) as { databaseConfigured: boolean };
    assert.equal(healthJson.databaseConfigured, false);

    const scans = await fetch(`${baseUrl}/api/v2/scans/${SCAN_ID}`);
    assert.equal(scans.status, 503);
    assert.deepEqual(await scans.json(), { error: "Database is not configured." });
  } finally {
    if (prevDb !== undefined) {
      process.env.DATABASE_URL = prevDb;
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("shouldUseInlineWorker enables inline execution on Vercel unless overridden", () => {
  const prevVercel = process.env.VERCEL;
  const prevInline = process.env.INLINE_SCAN_WORKER;

  try {
    delete process.env.VERCEL;
    delete process.env.INLINE_SCAN_WORKER;
    assert.equal(shouldUseInlineWorker(), false);

    process.env.VERCEL = "1";
    assert.equal(shouldUseInlineWorker(), true);

    process.env.INLINE_SCAN_WORKER = "false";
    assert.equal(shouldUseInlineWorker(), false);

    delete process.env.VERCEL;
    process.env.INLINE_SCAN_WORKER = "true";
    assert.equal(shouldUseInlineWorker(), true);
  } finally {
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
    if (prevInline === undefined) delete process.env.INLINE_SCAN_WORKER;
    else process.env.INLINE_SCAN_WORKER = prevInline;
  }
});

test("createInlineEnqueueScan schedules background scan execution via waitUntil hook", async () => {
  const scheduled: Promise<unknown>[] = [];
  const ranScanIds: string[] = [];

  const stubRepo = {
    async getScanInput() {
      return null;
    },
    async markScanRunning() {},
    async saveScanResults() {},
    async markScanFailed() {},
  };

  const enqueue = createInlineEnqueueScan(stubRepo, {
    scheduleBackground: (promise) => {
      scheduled.push(promise);
    },
    runScan: async (scanId) => {
      ranScanIds.push(scanId);
    },
  });

    const result = await enqueue(SCAN_ID);
  assert.equal(result, "inline");
  assert.equal(scheduled.length, 1);
  await Promise.all(scheduled);
  assert.deepEqual(ranScanIds, [SCAN_ID]);
});

test("POST /api/v2/scans shares rate-limit counters across separate API instances via persistent store", async () => {
  const counts = new Map<string, number>();
  const sharedKeys: string[] = [];
  const sharedRateLimitStore = {
    async consume(rawKey: string, windowMs: number) {
      sharedKeys.push(rawKey);
      const next = (counts.get(rawKey) ?? 0) + 1;
      counts.set(rawKey, next);
      return { totalHits: next, resetAt: new Date(Date.now() + windowMs) };
    },
  };

  const makeRepo = () => ({
    async createScan(params: { url: string | null; repoUrl: string | null; logs: string }) {
      return {
        ...makeReport("queued").scan,
        url: params.url,
        repoUrl: params.repoUrl,
      };
    },
    async getScanReport() {
      return null;
    },
  });

  const instanceA = await startServer({
    rateLimitMax: 2,
    rateLimitWindowMs: 60_000,
    trustProxy: 1,
    rateLimitStore: sharedRateLimitStore,
    repository: makeRepo(),
    enqueueScan: async () => "job-a",
  });
  const instanceB = await startServer({
    rateLimitMax: 2,
    rateLimitWindowMs: 60_000,
    trustProxy: 1,
    rateLimitStore: sharedRateLimitStore,
    repository: makeRepo(),
    enqueueScan: async () => "job-b",
  });

  try {
    const req1 = await fetch(`${instanceA.baseUrl}/api/v2/scans`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "198.51.100.88",
      },
      body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
    });
    assert.equal(req1.status, 202);

    const req2 = await fetch(`${instanceB.baseUrl}/api/v2/scans`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "198.51.100.88",
      },
      body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
    });
    assert.equal(req2.status, 202);

    const req3 = await fetch(`${instanceA.baseUrl}/api/v2/scans`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "198.51.100.88",
      },
      body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
    });
    assert.equal(req3.status, 429);
    assert.deepEqual(sharedKeys, ["198.51.100.88", "198.51.100.88", "198.51.100.88"]);
  } finally {
    await Promise.all([
      new Promise<void>((resolve) => instanceA.server.close(() => resolve())),
      new Promise<void>((resolve) => instanceB.server.close(() => resolve())),
    ]);
  }
});

const liveDbUrl = process.env.DATABASE_URL?.trim();
test(
  "E2E integration: POST /api/v2/scans -> worker -> PostgreSQL -> SSE & GET /api/v2/scans/:id",
  { skip: !liveDbUrl },
  async () => {
    const pool = createDbPool(liveDbUrl);
    const repository = new ScanRepository(pool);
    const rateSecret = `e2e-${randomUUID()}`;
    const e2eIp = `198.51.100.${Math.floor(Math.random() * 200) + 1}`;
    const rateHash = hashRateLimitKey(e2eIp, rateSecret);
    const rateLimitStore = new PostgresRateLimiter(pool, { secret: rateSecret });
    let createdScanId: string | null = null;

    const fakeFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/package-lock.json")) {
        return new Response(
          JSON.stringify({
            lockfileVersion: 3,
            packages: {
              "": { name: "e2e-demo", version: "1.0.0" },
              "node_modules/lodash": { version: "4.17.20" },
            },
          }),
          { status: 200 }
        );
      }
      if (url === "https://api.osv.dev/v1/querybatch") {
        return new Response(
          JSON.stringify({ results: [{ vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] }] }),
          { status: 200 }
        );
      }
      if (url === "https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm") {
        return new Response(
          JSON.stringify({
            id: "GHSA-35jh-r3h4-6jhm",
            summary: "Command injection in lodash",
            database_specific: { severity: "HIGH" },
            affected: [
              {
                package: { name: "lodash", ecosystem: "npm" },
                ranges: [{ events: [{ fixed: "4.17.21" }] }],
              },
            ],
          }),
          { status: 200 }
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const registry = createDefaultCollectorRegistry(
      { fetchImpl: fakeFetch },
      {},
      { fetchImpl: fakeFetch }
    );

    let workerPromise: Promise<void> | null = null;
    const { server, baseUrl } = await startServer({
      repository,
      rateLimitStore,
      trustProxy: 1,
      ssePollIntervalMs: 50,
      enqueueScan: async (scanId) => {
        createdScanId = scanId;
        workerPromise = processScanJob(scanId, {
          repository,
          registry,
          geminiEnabled: false,
        });
        return "e2e-inline";
      },
    });

    try {
      await runMigrations(pool, DEFAULT_MIGRATIONS_DIR);

      const submitRes = await fetch(`${baseUrl}/api/v2/scans`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": e2eIp,
        },
        body: JSON.stringify({
          repoUrl: "https://github.com/acme/e2e-demo",
          logs: "ERROR Stripe webhook signature verification failed sk_live_E2ESecret123",
        }),
      });
      assert.equal(submitRes.status, 202);
      const queued = (await submitRes.json()) as { scanId: string; status: string };
      assert.equal(queued.status, "queued");
      createdScanId = queued.scanId;

      const sseRes = await fetch(`${baseUrl}/api/v2/scans/${queued.scanId}/events`);
      assert.equal(sseRes.status, 200);
      const sseBody = await sseRes.text();
      assert.match(sseBody, /"status":"completed"/);

      if (workerPromise) {
        await workerPromise;
      }

      const reportRes = await fetch(`${baseUrl}/api/v2/scans/${queued.scanId}`);
      assert.equal(reportRes.status, 200);
      const report = (await reportRes.json()) as ScanReport;
      assert.equal(report.scan.status, "completed");
      assert.equal(report.scan.overallStatus, "critical");
      assert.ok(report.evidence.length === 4);
      assert.ok(report.findings.some((f) => f.ruleId === "osv-vulnerable-dependency"));
      assert.ok(report.findings.some((f) => f.ruleId === "log-pattern-match:broken_webhook"));
      for (const finding of report.findings) {
        assert.ok(finding.evidenceIds.length >= 1);
      }
      assert.doesNotMatch(JSON.stringify(report), /sk_live_E2ESecret123/);
    } finally {
      if (createdScanId) {
        await pool.query("DELETE FROM scans WHERE id = $1", [createdScanId]).catch(() => {});
      }
      await pool.query("DELETE FROM rate_limits WHERE key_hash = $1", [rateHash]).catch(() => {});
      await pool.end();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
);
