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

test("scanReducer preserves error when returning to input screen and updates SSE stageMessage", () => {
  let state = scanReducer(initialScanState, { type: "ENTER_INPUT" });
  assert.equal(state.screen, "input");
  assert.equal(state.error, null);

  state = scanReducer(state, { type: "SCAN_START" });
  assert.equal(state.screen, "loading");

  state = scanReducer(state, { type: "SCAN_PROGRESS", message: "SCANNING LOCKFILE..." });
  assert.equal(state.stageMessage, "SCANNING LOCKFILE...");

  state = scanReducer(state, { type: "SCAN_ERROR", error: "Server unavailable" });
  assert.equal(state.screen, "input");
  assert.equal(state.error, "Server unavailable");

  state = scanReducer(state, { type: "RESET_TO_INPUT" });
  assert.equal(state.screen, "input");
  assert.equal(state.error, null);
});

test("App.jsx uses v2 APIs, displays real health/evidence/not-checked states, and avoids clearing errors on screen change", async () => {
  const appSource = await fs.readFile(path.join(frontendRoot, "src", "App.jsx"), "utf8");
  assert.doesNotMatch(appSource, /useEffect\(\(\)\s*=>\s*\{\s*setError\(null\)/);
  assert.doesNotMatch(appSource, /\[ CORE_STATUS: ONLINE \]/);
  assert.match(appSource, /CHECK_COVERAGE/);
  assert.match(appSource, /NOT CHECKED/);
  assert.match(appSource, /EVIDENCE_LINKED/);
  assert.match(appSource, /do not paste.*(personal data|secrets|passwords)/i);
  assert.doesNotMatch(appSource, /fetchRecentScans/);
});

test("recent scans are stored in browser localStorage rather than fetched from a shared endpoint", async () => {
  const v2Api = await import("../src/v2Api.js");
  assert.equal("fetchRecentScans" in v2Api, false);
  assert.equal(typeof v2Api.loadLocalRecentScans, "function");
  assert.equal(typeof v2Api.saveLocalRecentScan, "function");

  const backing = new Map();
  const mockStorage = {
    getItem: (k) => (backing.has(k) ? backing.get(k) : null),
    setItem: (k, v) => backing.set(k, String(v)),
  };

  // Corrupted storage falls back safely to empty list
  mockStorage.setItem("nightlamp_recent_scans", "{broken-json");
  assert.deepEqual(v2Api.loadLocalRecentScans(mockStorage), []);

  const first = v2Api.saveLocalRecentScan(
    { id: "11111111-1111-4111-8111-111111111111", label: "github.com/org/a", status: "queued" },
    mockStorage
  );
  assert.equal(first.length, 1);

  const updated = v2Api.saveLocalRecentScan(
    { id: "11111111-1111-4111-8111-111111111111", label: "github.com/org/a", status: "completed" },
    mockStorage
  );
  assert.equal(updated.length, 1);
  assert.equal(updated[0].status, "completed");
});

test("Vite dev server proxies /api/v2 to v2 API and /api to legacy backend", async () => {
  const v2Calls = [];
  const v1Calls = [];

  const mockV2 = http.createServer((req, res) => {
    v2Calls.push(req.url);
    res.writeHead(202, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ scanId: "11111111-1111-4111-8111-111111111111", status: "queued" }));
  });

  const mockV1 = http.createServer((req, res) => {
    v1Calls.push(req.url);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok" }));
  });

  await Promise.all([
    new Promise((resolve) => mockV2.listen(0, "127.0.0.1", resolve)),
    new Promise((resolve) => mockV1.listen(0, "127.0.0.1", resolve)),
  ]);

  const previousV1 = process.env.VITE_API_TARGET;
  const previousV2 = process.env.VITE_V2_API_TARGET;
  process.env.VITE_API_TARGET = `http://127.0.0.1:${mockV1.address().port}`;
  process.env.VITE_V2_API_TARGET = `http://127.0.0.1:${mockV2.address().port}`;

  const vite = await createServer({
    root: frontendRoot,
    server: { host: "127.0.0.1", port: 0, strictPort: false },
    logLevel: "silent",
  });

  try {
    await vite.listen();
    const port = vite.httpServer.address().port;

    const v2Res = await fetch(`http://127.0.0.1:${port}/api/v2/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repoUrl: "https://github.com/org/repo" }),
    });
    assert.equal(v2Res.status, 202);
    assert.deepEqual(v2Calls, ["/api/v2/scans"]);

    const v1Res = await fetch(`http://127.0.0.1:${port}/api/health`);
    assert.equal(v1Res.status, 200);
    assert.deepEqual(v1Calls, ["/api/health"]);
  } finally {
    await vite.close();
    await Promise.all([
      new Promise((resolve) => mockV2.close(resolve)),
      new Promise((resolve) => mockV1.close(resolve)),
    ]);
    if (previousV1 === undefined) delete process.env.VITE_API_TARGET;
    else process.env.VITE_API_TARGET = previousV1;
    if (previousV2 === undefined) delete process.env.VITE_V2_API_TARGET;
    else process.env.VITE_V2_API_TARGET = previousV2;
  }
});

test("sample report, coverage pass/fail labels, error hints, and JSON export work cleanly", async () => {
  const { SAMPLE_SCAN_REPORT } = await import("../src/sampleReport.js");
  const {
    buildReportExportFilename,
    getCheckCoverageOutcome,
    getErrorActionHint,
    serializeReportJson,
    sortFindingsBySeverity,
    summarizeReportCounts,
  } = await import("../src/coverageHelper.js");

  assert.equal(SAMPLE_SCAN_REPORT.scan.status, "completed");
  assert.equal(SAMPLE_SCAN_REPORT.evidence.length, 4);
  assert.ok(SAMPLE_SCAN_REPORT.findings.length >= 2);

  const counts = summarizeReportCounts(SAMPLE_SCAN_REPORT);
  assert.deepEqual(counts, {
    critical: 1,
    warning: 1,
    info: 0,
    totalFindings: 2,
    passed: 2,
    issues: 2,
    notChecked: 0,
    errors: 0,
  });

  const sorted = sortFindingsBySeverity([
    { id: "1", severity: "info" },
    { id: "2", severity: "critical" },
    { id: "3", severity: "warning" },
  ]);
  assert.deepEqual(
    sorted.map((f) => f.severity),
    ["critical", "warning", "info"]
  );

  const depOutcome = getCheckCoverageOutcome(
    SAMPLE_SCAN_REPORT.evidence[0],
    SAMPLE_SCAN_REPORT.findings
  );
  const httpOutcome = getCheckCoverageOutcome(
    SAMPLE_SCAN_REPORT.evidence[1],
    SAMPLE_SCAN_REPORT.findings
  );
  assert.equal(depOutcome.label, "FAILED (1)");
  assert.equal(httpOutcome.label, "PASSED");

  assert.match(getErrorActionHint("Too many requests"), /rate limit/i);
  assert.equal(buildReportExportFilename(SAMPLE_SCAN_REPORT), "nightlamp-report-00000000.json");
  assert.doesNotThrow(() => JSON.parse(serializeReportJson(SAMPLE_SCAN_REPORT)));

  const appSource = await fs.readFile(path.join(frontendRoot, "src", "App.jsx"), "utf8");
  assert.match(appSource, /lazy\(\(\)\s*=>\s*import\("\.\/LineWaves"\)\)/);
  assert.match(appSource, /VIEW_SAMPLE_REPORT/);
  assert.match(appSource, /EXPORT_JSON/);
  assert.match(appSource, /PrintableReport/);
  assert.match(appSource, /fullReport\.scan\.status === "failed"/);
  assert.match(appSource, /fullReport\.scan\.status === "queued"/);
});
