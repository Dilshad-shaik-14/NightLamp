import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createApiApp } from "../src/index.js";

function startServer() {
  const app = createApiApp();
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

test("POST /api/v2/scans/validate uses @nightlamp/shared CreateScanInputSchema", async () => {
  const { server, baseUrl } = await startServer();
  try {
    const invalid = await fetch(`${baseUrl}/api/v2/scans/validate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "", repoUrl: "", logs: "" }),
    });
    assert.equal(invalid.status, 400);

    const valid = await fetch(`${baseUrl}/api/v2/scans/validate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
    });
    assert.equal(valid.status, 200);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
