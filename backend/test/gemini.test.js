const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createApp } = require("../server");

function startApp(options) {
  const app = createApp(options);
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

function makeFakeReport() {
  return {
    app_name: "Test App",
    overall_status: "warning",
    modules: [],
    summary: "Mocked report.",
  };
}

test("Rejects disallowed, deprecated, or path-injected model names with 400 before calling Gemini", async () => {
  let geminiCalled = false;
  const { server, baseUrl } = await startApp({
    geminiFetch: async () => {
      geminiCalled = true;
      throw new Error("Should not call Gemini");
    },
  });

  try {
    for (const badModel of ["gemini-2.5-pro", "gemini-2.0-flash-lite", "../other", "gemini-3.6-flash?evil=1"]) {
      const res = await fetch(`${baseUrl}/api/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ logs: "error log", model: badModel }),
      });
      assert.equal(res.status, 400, `Expected 400 for ${badModel}`);
      const body = await res.json();
      assert.equal(body.error, "Unsupported model requested.");
    }
    assert.equal(geminiCalled, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Ignores req.body.apiKey and only reads server GEMINI_API_KEY", async () => {
  const previousKey = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;
  let geminiCalled = false;

  const { server, baseUrl } = await startApp({
    geminiFetch: async () => {
      geminiCalled = true;
      throw new Error("Should not call Gemini");
    },
  });

  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ logs: "error log", apiKey: "attacker-supplied-key" }),
    });
    assert.equal(res.status, 503);
    assert.equal(geminiCalled, false);
  } finally {
    if (previousKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = previousKey;
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Sends key in x-goog-api-key header (not URL), uses Gemini 3 thinkingLevel, and falls back on 429", async () => {
  const previousKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = "test-placeholder-key";
  const calls = [];

  const { server, baseUrl } = await startApp({
    geminiFetch: async (url, init) => {
      calls.push({ url, headers: init.headers, body: JSON.parse(init.body) });
      if (calls.length === 1) {
        return {
          ok: false,
          status: 429,
          json: async () => ({ error: { message: "Quota exceeded" } }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          candidates: [{ content: { parts: [{ text: JSON.stringify(makeFakeReport()) }] } }],
        }),
      };
    },
  });

  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ logs: "Sample error log", model: "gemini-3.8-flash" }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.app_name, "Test App");

    // 1st call: requested gemini-3.8-flash with LOW thinkingLevel (MINIMAL is unsupported on 3.8-flash)
    assert.equal(
      calls[0].url,
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent"
    );
    assert.equal(calls[0].headers["x-goog-api-key"], "test-placeholder-key");
    assert.equal(calls[0].body.generationConfig.thinkingConfig.thinkingLevel, "LOW");
    assert.equal(calls[0].body.generationConfig.thinkingConfig.thinkingBudget, undefined);

    // 2nd call: fallback to gemini-3.6-flash with MINIMAL thinkingLevel
    assert.equal(
      calls[1].url,
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent"
    );
    assert.equal(calls[1].headers["x-goog-api-key"], "test-placeholder-key");
    assert.equal(calls[1].body.generationConfig.thinkingConfig.thinkingLevel, "MINIMAL");
  } finally {
    if (previousKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = previousKey;
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Aborts hanging Gemini requests after timeout and returns 502", async () => {
  const previousKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = "test-placeholder-key";

  const { server, baseUrl } = await startApp({
    geminiTimeoutMs: 30,
    geminiFetch: (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => {
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
        });
      }),
  });

  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ logs: "Sample error log" }),
    });
    assert.equal(res.status, 502);
    const body = await res.json();
    assert.match(body.error, /timed out/i);
  } finally {
    if (previousKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = previousKey;
    await new Promise((resolve) => server.close(resolve));
  }
});
