import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CreateScanInputSchema,
  EvidenceSchema,
  FindingSchema,
  ScanProgressEventSchema,
  ScanReportSchema,
} from "../src/index.js";

const SCAN_ID = "11111111-1111-4111-8111-111111111111";
const EVIDENCE_ID = "22222222-2222-4222-8222-222222222222";
const FINDING_ID = "33333333-3333-4333-8333-333333333333";
const NOW = "2026-12-16T12:00:00.000Z";

test("CreateScanInputSchema requires at least one non-empty input", () => {
  const empty = CreateScanInputSchema.safeParse({ url: "", repoUrl: "", logs: "   " });
  assert.equal(empty.success, false);

  const valid = CreateScanInputSchema.safeParse({
    repoUrl: "https://github.com/org/repo",
  });
  assert.equal(valid.success, true);
});

test("FindingSchema rejects findings without linked evidenceIds", () => {
  const noEvidence = FindingSchema.safeParse({
    id: FINDING_ID,
    scanId: SCAN_ID,
    evidenceIds: [],
    ruleId: "osv-vulnerable-dependency",
    issueType: "DEPRECATED_DEPENDENCY",
    severity: "critical",
    title: "Vulnerable dependency found",
    explanation: "Package lodash@4.17.20 has a known CVE.",
    remediation: ["Upgrade lodash to >= 4.17.21"],
    aiGenerated: false,
    createdAt: NOW,
  });
  assert.equal(noEvidence.success, false);

  const withEvidence = FindingSchema.safeParse({
    id: FINDING_ID,
    scanId: SCAN_ID,
    evidenceIds: [EVIDENCE_ID],
    ruleId: "osv-vulnerable-dependency",
    issueType: "DEPRECATED_DEPENDENCY",
    severity: "critical",
    title: "Vulnerable dependency found",
    explanation: "Package lodash@4.17.20 has a known CVE.",
    remediation: ["Upgrade lodash to >= 4.17.21"],
    aiGenerated: false,
    createdAt: NOW,
  });
  assert.equal(withEvidence.success, true);
});

test("EvidenceSchema supports not_checked state so unchecked systems are never reported healthy", () => {
  const unchecked = EvidenceSchema.safeParse({
    id: EVIDENCE_ID,
    scanId: SCAN_ID,
    collector: "http_tls",
    status: "not_checked",
    summary: "No target URL was provided.",
    data: {},
    createdAt: NOW,
  });
  assert.equal(unchecked.success, true);
});

test("ScanProgressEventSchema and ScanReportSchema validate full v2 payload shapes", () => {
  const event = ScanProgressEventSchema.safeParse({
    scanId: SCAN_ID,
    status: "running",
    stage: "dependency",
    message: "Checking lockfile dependencies against OSV",
    timestamp: NOW,
  });
  assert.equal(event.success, true);

  const report = ScanReportSchema.safeParse({
    scan: {
      id: SCAN_ID,
      projectId: null,
      status: "completed",
      overallStatus: "critical",
      url: null,
      repoUrl: "https://github.com/org/repo",
      aiAvailable: false,
      error: null,
      createdAt: NOW,
      startedAt: NOW,
      completedAt: NOW,
    },
    evidence: [
      {
        id: EVIDENCE_ID,
        scanId: SCAN_ID,
        collector: "dependency",
        status: "checked",
        summary: "Scanned 120 dependencies.",
        data: { count: 120 },
        createdAt: NOW,
      },
    ],
    findings: [
      {
        id: FINDING_ID,
        scanId: SCAN_ID,
        evidenceIds: [EVIDENCE_ID],
        ruleId: "osv-vulnerable-dependency",
        issueType: "DEPRECATED_DEPENDENCY",
        severity: "critical",
        title: "Vulnerable dependency found",
        explanation: "Template fallback explanation when AI is unavailable.",
        remediation: ["Upgrade package"],
        aiGenerated: false,
        createdAt: NOW,
      },
    ],
  });
  assert.equal(report.success, true);
});
