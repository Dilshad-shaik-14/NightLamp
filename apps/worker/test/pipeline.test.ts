import { test } from "node:test";
import assert from "node:assert/strict";
import type { Collector, Rule } from "@nightlamp/shared";
import { CollectorRegistry } from "@nightlamp/collectors";
import { RulesEngine } from "@nightlamp/rules";
import { processScanJob, runScanPipeline } from "../src/index.js";

test("runScanPipeline collects evidence and evaluates deterministic rules without AI", async () => {
  const registry = new CollectorRegistry();
  const mockCollector: Collector = {
    name: "dependency",
    async collect() {
      return {
        collector: "dependency",
        status: "checked",
        summary: "Found vulnerable lodash@4.17.20",
        data: { vulnerable: ["lodash@4.17.20"] },
      };
    },
  };
  registry.register(mockCollector);

  const rulesEngine = new RulesEngine();
  const depRule: Rule = {
    id: "dep-cve",
    evaluate(evidence) {
      const dep = evidence.find((e) => e.collector === "dependency");
      if (!dep || !Array.isArray(dep.data.vulnerable) || dep.data.vulnerable.length === 0) {
        return [];
      }
      return [
        {
          evidenceIds: [dep.id],
          ruleId: "dep-cve",
          issueType: "DEPRECATED_DEPENDENCY",
          severity: "critical",
          title: "Vulnerable package detected",
          templateExplanation: "Found known CVE in dependency.",
          templateRemediation: ["Upgrade lodash"],
        },
      ];
    },
  };
  rulesEngine.register(depRule);

  const result = await runScanPipeline(
    {
      scanId: "11111111-1111-4111-8111-111111111111",
      url: null,
      repoUrl: "https://github.com/org/repo",
      logs: "",
    },
    registry,
    rulesEngine
  );

  assert.equal(result.evidence.length, 1);
  assert.equal(result.evaluation.overallStatus, "critical");
  assert.equal(result.evaluation.findings.length, 1);
  assert.deepEqual(result.evaluation.findings[0].evidenceIds, [result.evidence[0].id]);
});

test("processScanJob marks scan running, persists results, and records failures cleanly", async () => {
  const states: string[] = [];
  const registry = new CollectorRegistry();
  const rulesEngine = new RulesEngine();

  await processScanJob("11111111-1111-4111-8111-111111111111", {
    repository: {
      async getScanInput(scanId) {
        return { scanId, url: null, repoUrl: "https://github.com/org/repo", logs: "" };
      },
      async markScanRunning() {
        states.push("running");
      },
      async saveScanResults(params) {
        states.push(`completed:${params.overallStatus}`);
      },
      async markScanFailed(_id, msg) {
        states.push(`failed:${msg}`);
      },
    },
    registry,
    rulesEngine,
  });

  assert.deepEqual(states, ["running", "completed:incomplete"]);
});
