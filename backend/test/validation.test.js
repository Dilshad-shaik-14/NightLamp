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

test("POST /api/analyze without body returns 400 JSON instead of 500 crash", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/api/analyze`, { method: "POST" });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error, "Request body must be a JSON object.");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("POST /api/analyze with malformed JSON returns 400 JSON instead of HTML error page", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });
    assert.equal(res.status, 400);
    assert.match(res.headers.get("content-type") || "", /application\/json/);
    const body = await res.json();
    assert.equal(body.error, "Invalid JSON body.");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("POST /api/analyze rejects non-object JSON bodies (array) with 400", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(["not", "an", "object"]),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error, "Request body must be a JSON object.");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("POST /api/analyze rejects non-string fields with 400", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: { evil: true } }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error, "Field 'url' must be a string.");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("POST /api/analyze rejects empty or whitespace-only inputs with 400", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "   ", repo: "", logs: "  " }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error, "Provide at least one input.");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("POST /api/analyze rejects non-http(s) protocols and malformed scheme syntax with 400", async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    for (const badUrl of ["ftp://example.com", "file:///etc/passwd", "javascript:alert(1)", "http:127.0.0.1"]) {
      const res = await fetch(`${baseUrl}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: badUrl }),
      });
      assert.equal(res.status, 400, `Expected 400 for ${badUrl}`);
      const body = await res.json();
      assert.match(body.error, /http:\/\/ or https:\/\//);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
