import { test } from "node:test";
import assert from "node:assert/strict";
import type { EvidenceRecord, Rule } from "@nightlamp/shared";
import { RulesEngine } from "../src/index.js";

test("RulesEngine returns incomplete instead of healthy when any check is not_checked", () => {
  const engine = new RulesEngine();
  const evidence: EvidenceRecord[] = [
    {
      id: "22222222-2222-4222-8222-222222222222",
      collector: "dependency",
      status: "checked",
      summary: "No CVEs",
      data: {},
    },
    {
      id: "33333333-3333-4333-8333-333333333333",
      collector: "http_tls",
      status: "not_checked",
      summary: "No URL provided",
      data: {},
    },
  ];

  const result = engine.evaluate(evidence);
  assert.equal(result.findings.length, 0);
  assert.equal(result.overallStatus, "incomplete");
});

test("RulesEngine marks overallStatus critical when a rule produces a critical finding", () => {
  const engine = new RulesEngine();
  const criticalRule: Rule = {
    id: "sample-critical",
    evaluate(evidence) {
      return [
        {
          evidenceIds: [evidence[0].id],
          ruleId: "sample-critical",
          issueType: "DEPRECATED_DEPENDENCY",
          severity: "critical",
          title: "Known vulnerability",
          templateExplanation: "Package has a critical CVE.",
          templateRemediation: ["Upgrade package"],
        },
      ];
    },
  };

  engine.register(criticalRule);
  const result = engine.evaluate([
    {
      id: "22222222-2222-4222-8222-222222222222",
      collector: "dependency",
      status: "checked",
      summary: "Found 1 vulnerable package",
      data: {},
    },
  ]);

  assert.equal(result.overallStatus, "critical");
  assert.equal(result.findings.length, 1);
});
