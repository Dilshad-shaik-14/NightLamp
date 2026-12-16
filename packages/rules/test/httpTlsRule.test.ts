import { test } from "node:test";
import assert from "node:assert/strict";
import { HttpTlsRule } from "../src/index.js";

const EVIDENCE_ID = "44444444-4444-4444-8444-444444444444";

test("HttpTlsRule flags 503 unreachable/server errors as critical", () => {
  const rule = new HttpTlsRule();
  const findings = rule.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "http_tls",
      status: "checked",
      summary: "HTTP 503 in 120ms",
      data: {
        reachable: true,
        url: "https://app.example.com",
        statusCode: 503,
        tls: { checked: true, validTo: "2027-06-01T00:00:00.000Z", daysRemaining: 160 },
      },
    },
  ]);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "critical");
  assert.equal(findings[0].issueType, "HTTP_ENDPOINT_FAILURE");
  assert.deepEqual(findings[0].evidenceIds, [EVIDENCE_ID]);
});

test("HttpTlsRule flags TLS certificates expiring within 30 days using real validTo dates", () => {
  const rule = new HttpTlsRule();
  const findings = rule.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "http_tls",
      status: "checked",
      summary: "HTTP 200 in 80ms, TLS expires in 10d",
      data: {
        reachable: true,
        url: "https://app.example.com",
        statusCode: 200,
        tls: { checked: true, validTo: "2026-12-26T00:00:00.000Z", daysRemaining: 10 },
      },
    },
  ]);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "warning");
  assert.equal(findings[0].issueType, "TLS_EXPIRY_OR_ERROR");
  assert.match(findings[0].templateExplanation, /2026-12-26T00:00:00\.000Z/);

  // Healthy 200 + 90 days remaining triggers 0 findings
  const healthy = rule.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "http_tls",
      status: "checked",
      summary: "HTTP 200 in 80ms, TLS expires in 90d",
      data: {
        reachable: true,
        url: "https://app.example.com",
        statusCode: 200,
        tls: { checked: true, validTo: "2027-03-16T00:00:00.000Z", daysRemaining: 90 },
      },
    },
  ]);
  assert.equal(healthy.length, 0);
});

test("HttpTlsRule flags expired TLS certificates as critical", () => {
  const rule = new HttpTlsRule();
  const findings = rule.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "http_tls",
      status: "checked",
      summary: "HTTP 200 in 80ms, TLS expires in -2d",
      data: {
        reachable: true,
        url: "https://app.example.com",
        statusCode: 200,
        tls: { checked: true, validTo: "2026-12-14T00:00:00.000Z", daysRemaining: -2 },
      },
    },
  ]);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "critical");
  assert.equal(findings[0].ruleId, "tls-expired");
});
