import { test } from "node:test";
import assert from "node:assert/strict";
import type { EvidenceRecord } from "@nightlamp/shared";
import {
  createDefaultRulesEngine,
  DependencyVulnerabilityRule,
  mapOsvSeverity,
} from "../src/index.js";

const EVIDENCE_ID = "22222222-2222-4222-8222-222222222222";

test("mapOsvSeverity maps OSV severities deterministically", () => {
  assert.equal(mapOsvSeverity("CRITICAL"), "critical");
  assert.equal(mapOsvSeverity("HIGH"), "critical");
  assert.equal(mapOsvSeverity("MODERATE"), "warning");
  assert.equal(mapOsvSeverity("MEDIUM"), "warning");
  assert.equal(mapOsvSeverity("LOW"), "info");
  assert.equal(mapOsvSeverity("UNKNOWN"), "info");
});

test("DependencyVulnerabilityRule skips not_checked evidence and flags real OSV vulns with linked evidenceIds", () => {
  const engine = createDefaultRulesEngine();

  const unchecked = engine.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "dependency",
      status: "not_checked",
      summary: "No repository URL provided.",
      data: {},
    },
  ]);
  assert.equal(unchecked.findings.length, 0);
  assert.equal(unchecked.overallStatus, "incomplete");

  const vulnerableEvidence: EvidenceRecord = {
    id: EVIDENCE_ID,
    collector: "dependency",
    status: "checked",
    summary: "Scanned 2 packages; found 1 vulnerable package",
    data: {
      source: "package-lock.json",
      scannedPackageCount: 2,
      vulnerabilities: [
        {
          packageName: "lodash",
          installedVersion: "4.17.20",
          id: "GHSA-35jh-r3h4-6jhm",
          aliases: ["CVE-2021-23337"],
          severity: "HIGH",
          summary: "Command Injection in lodash",
          fixedVersion: "4.17.21",
        },
        {
          packageName: "lodash",
          installedVersion: "4.17.20",
          id: "GHSA-29mw-wpgm-hmr9",
          aliases: ["CVE-2020-28500"],
          severity: "MODERATE",
          summary: "ReDoS in lodash",
          fixedVersion: "4.17.21",
        },
      ],
    },
  };

  const result = engine.evaluate([vulnerableEvidence]);
  assert.equal(result.overallStatus, "critical");
  assert.equal(result.findings.length, 1);
  assert.deepEqual(result.findings[0].evidenceIds, [EVIDENCE_ID]);
  assert.equal(result.findings[0].issueType, "DEPRECATED_DEPENDENCY");
  assert.match(result.findings[0].title, /lodash@4\.17\.20 \(2 advisories\)/);
  assert.match(result.findings[0].templateExplanation, /CVE-2021-23337/);
  assert.match(result.findings[0].templateRemediation[1], /npm install lodash@4\.17\.21/);
});

test("DependencyVulnerabilityRule adds info notice when only package.json (no lockfile) was scanned", () => {
  const rule = new DependencyVulnerabilityRule();
  const findings = rule.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "dependency",
      status: "checked",
      summary: "Scanned 1 package from package.json",
      data: {
        source: "package.json",
        scannedPackageCount: 1,
        vulnerabilities: [],
      },
    },
  ]);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "info");
  assert.equal(findings[0].ruleId, "missing-lockfile");
  assert.deepEqual(findings[0].evidenceIds, [EVIDENCE_ID]);
});
