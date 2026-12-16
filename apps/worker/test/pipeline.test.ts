import { test } from "node:test";
import assert from "node:assert/strict";
import type { Collector, EvidenceRecord, OverallStatus, Rule } from "@nightlamp/shared";
import { CollectorRegistry, createDefaultCollectorRegistry } from "@nightlamp/collectors";
import type { PersistedFindingInput } from "@nightlamp/db";
import { createDefaultRulesEngine, RulesEngine } from "@nightlamp/rules";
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

test("processScanJob runs lockfile -> OSV -> deterministic rules -> saved report without AI", async () => {
  const fakeFetch: typeof fetch = async (input) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.endsWith("/package-lock.json")) {
      return new Response(
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "vuln-demo", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.20" },
          },
        }),
        { status: 200 }
      );
    }
    if (url === "https://api.osv.dev/v1/querybatch") {
      return new Response(
        JSON.stringify({ results: [{ vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] }] }),
        { status: 200 }
      );
    }
    if (url === "https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm") {
      return new Response(
        JSON.stringify({
          id: "GHSA-35jh-r3h4-6jhm",
          aliases: ["CVE-2021-23337"],
          summary: "Command Injection in lodash",
          database_specific: { severity: "HIGH" },
          affected: [
            {
              package: { name: "lodash", ecosystem: "npm" },
              ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
            },
          ],
        }),
        { status: 200 }
      );
    }
    return new Response("Not found", { status: 404 });
  };

  let saved: {
    overallStatus: OverallStatus;
    aiAvailable: boolean;
    evidence: EvidenceRecord[];
    findings: PersistedFindingInput[];
  } | null = null;
  const states: string[] = [];

  await processScanJob("11111111-1111-4111-8111-111111111111", {
    repository: {
      async getScanInput(scanId) {
        return { scanId, url: null, repoUrl: "https://github.com/org/vuln-demo", logs: "" };
      },
      async markScanRunning() {
        states.push("running");
      },
      async saveScanResults(params) {
        states.push("completed");
        saved = params;
      },
      async markScanFailed(_id, msg) {
        states.push(`failed:${msg}`);
      },
    },
    registry: createDefaultCollectorRegistry({ fetchImpl: fakeFetch }, {}, { fetchImpl: fakeFetch }),
    rulesEngine: createDefaultRulesEngine(),
    explainerOptions: { enabled: false },
  });

  assert.deepEqual(states, ["running", "completed"]);
  assert.ok(saved);
  const result = saved!;
  assert.equal(result.overallStatus, "critical");
  assert.equal(result.aiAvailable, false);
  assert.equal(result.evidence.length, 4);
  assert.equal(result.evidence.filter((e) => e.status === "not_checked").length, 3);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].aiGenerated, false);
  assert.equal(result.findings[0].issueType, "DEPRECATED_DEPENDENCY");
  assert.match(result.findings[0].title, /lodash@4\.17\.20/);
});

test("processScanJob enhances findings with AI explainer when Gemini is enabled while keeping deterministic severity", async () => {
  const fakeCollectorFetch: typeof fetch = async (input) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.endsWith("/package-lock.json")) {
      return new Response(
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "vuln-demo", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.20" },
          },
        }),
        { status: 200 }
      );
    }
    if (url === "https://api.osv.dev/v1/querybatch") {
      return new Response(
        JSON.stringify({ results: [{ vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] }] }),
        { status: 200 }
      );
    }
    if (url === "https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm") {
      return new Response(
        JSON.stringify({
          id: "GHSA-35jh-r3h4-6jhm",
          aliases: ["CVE-2021-23337"],
          summary: "Command Injection in lodash",
          database_specific: { severity: "HIGH" },
          affected: [
            {
              package: { name: "lodash", ecosystem: "npm" },
              ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
            },
          ],
        }),
        { status: 200 }
      );
    }
    return new Response("Not found", { status: 404 });
  };

  let saved: {
    overallStatus: OverallStatus;
    aiAvailable: boolean;
    findings: PersistedFindingInput[];
  } | null = null;

  await processScanJob("11111111-1111-4111-8111-111111111111", {
    repository: {
      async getScanInput(scanId) {
        return { scanId, url: null, repoUrl: "https://github.com/org/vuln-demo", logs: "" };
      },
      async markScanRunning() {},
      async saveScanResults(params) {
        saved = params;
      },
      async markScanFailed() {},
    },
    registry: createDefaultCollectorRegistry(
      { fetchImpl: fakeCollectorFetch },
      {},
      { fetchImpl: fakeCollectorFetch }
    ),
    rulesEngine: createDefaultRulesEngine(),
    explainerOptions: {
      apiKey: "placeholder-key",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            candidates: [
              {
                content: {
                  parts: [
                    {
                      text: JSON.stringify({
                        explanation: "Lodash 4.17.20 allows command injection and must be upgraded.",
                        remediation: ["Run npm install lodash@4.17.21 and re-run tests."],
                      }),
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200 }
        ),
    },
  });

  assert.ok(saved);
  const result = saved!;
  assert.equal(result.overallStatus, "critical");
  assert.equal(result.aiAvailable, true);
  assert.equal(result.findings[0].aiGenerated, true);
  assert.match(result.findings[0].explanation || "", /command injection/i);
});
