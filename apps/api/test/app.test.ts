import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { ScanReport } from "@nightlamp/shared";
import { createApiApp, type ApiDependencies } from "../src/index.js";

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
  const { server, baseUrl } = await startServer();
  try {
    const res = await fetch(`${baseUrl}/api/v2/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body, { status: "ok", version: "2.0.0" });
  } finally {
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

test("GET /api/v2/scans and GET /api/v2/scans/:id return history and report", async () => {
  const sampleReport = makeReport("completed");

  const { server, baseUrl } = await startServer({
    repository: {
      async createScan() {
        return sampleReport.scan;
      },
      async getScanReport(id) {
        return id === SCAN_ID ? sampleReport : null;
      },
      async listRecentScans() {
        return [sampleReport.scan];
      },
    },
  });

  try {
    const listRes = await fetch(`${baseUrl}/api/v2/scans`);
    assert.equal(listRes.status, 200);
    const listBody = (await listRes.json()) as { scans: unknown[] };
    assert.equal(listBody.scans.length, 1);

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
