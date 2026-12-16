const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const app = require("../server");

function startTestServer() {
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test("GET /api/health responds 200 with ok status after dependency updates", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, "ok");
    assert.equal(typeof body.gemini, "boolean");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
