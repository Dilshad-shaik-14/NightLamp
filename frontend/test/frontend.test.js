import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";
import { initialScanState, scanReducer } from "../src/scanState.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");

test("scanReducer preserves error when returning to input screen after a failed scan", () => {
  let state = scanReducer(initialScanState, { type: "ENTER_INPUT" });
  assert.equal(state.screen, "input");
  assert.equal(state.error, null);

  state = scanReducer(state, { type: "SCAN_START" });
  assert.equal(state.screen, "loading");
  assert.equal(state.error, null);

  state = scanReducer(state, { type: "SCAN_ERROR", error: "Server unavailable" });
  assert.equal(state.screen, "input");
  assert.equal(state.error, "Server unavailable");

  state = scanReducer(state, { type: "RESET_TO_INPUT" });
  assert.equal(state.screen, "input");
  assert.equal(state.error, null);
});

test("App.jsx does not clear error in a [screen] useEffect and uses current Gemini 3 models", async () => {
  const appSource = await fs.readFile(path.join(frontendRoot, "src", "App.jsx"), "utf8");
  assert.doesNotMatch(appSource, /useEffect\(\(\)\s*=>\s*\{\s*setError\(null\)/);
  assert.match(appSource, /value="gemini-3\.6-flash"/);
  assert.match(appSource, /value="gemini-3\.5-flash-lite"/);
  assert.match(appSource, /value="gemini-3\.8-flash"/);
  assert.doesNotMatch(appSource, /gemini-2\.0-flash-lite/);
  assert.doesNotMatch(appSource, /gemini-2\.5-flash/);
});

test("Vite dev server proxies /api requests to the backend target", async () => {
  const received = [];
  const mockBackend = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      received.push({ method: req.method, url: req.url, body });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ proxied: true, path: req.url }));
    });
  });

  await new Promise((resolve) => mockBackend.listen(0, "127.0.0.1", resolve));
  const backendPort = mockBackend.address().port;

  const previousTarget = process.env.VITE_API_TARGET;
  process.env.VITE_API_TARGET = `http://127.0.0.1:${backendPort}`;

  const vite = await createServer({
    root: frontendRoot,
    server: { host: "127.0.0.1", port: 0, strictPort: false },
    logLevel: "silent",
  });

  try {
    await vite.listen();
    const address = vite.httpServer.address();
    const res = await fetch(`http://127.0.0.1:${address.port}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ logs: "test" }),
    });
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.proxied, true);
    assert.equal(json.path, "/api/analyze");
    assert.equal(received.length, 1);
  } finally {
    await vite.close();
    await new Promise((resolve) => mockBackend.close(resolve));
    if (previousTarget === undefined) delete process.env.VITE_API_TARGET;
    else process.env.VITE_API_TARGET = previousTarget;
  }
});
