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
          id: SCAN_ID,
          projectId: null,
          status: "queued",
          overallStatus: null,
          url: params.url,
          repoUrl: params.repoUrl,
          aiAvailable: false,
          error: null,
          createdAt: NOW,
          startedAt: null,
          completedAt: null,
        };
      },
      async getScanReport() {
        return null;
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

test("GET /api/v2/scans/:id validates UUID, handles 404, and returns 200 report", async () => {
  const sampleReport: ScanReport = {
    scan: {
      id: SCAN_ID,
      projectId: null,
      status: "completed",
      overallStatus: "incomplete",
      url: null,
      repoUrl: "https://github.com/org/repo",
      aiAvailable: false,
      error: null,
      createdAt: NOW,
      startedAt: NOW,
      completedAt: NOW,
    },
    evidence: [],
    findings: [],
  };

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
