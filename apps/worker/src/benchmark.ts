import { EventEmitter } from "node:events";
import http from "node:http";
import type https from "node:https";
import { fileURLToPath } from "node:url";
import { createDefaultCollectorRegistry, type HttpTlsCollectorOptions } from "@nightlamp/collectors";
import { explainFindings } from "@nightlamp/explainer";
import { createDefaultRulesEngine } from "@nightlamp/rules";
import type { OverallStatus } from "@nightlamp/shared";
import {
  BENCHMARK_NOW_MS,
  buildPlantedFaultScenarios,
  type HttpSimulationSpec,
  type PlantedFaultScenario,
  type ScenarioCategory,
} from "./benchmarkFixtures.js";
import { runScanPipeline } from "./index.js";

export interface ScenarioBenchmarkResult {
  id: string;
  name: string;
  category: ScenarioCategory;
  expectedStatus: OverallStatus;
  actualStatus: OverallStatus;
  expectedRuleIds: string[];
  detectedRuleIds: string[];
  missedExpectedRuleIds: string[];
  unexpectedRuleIds: string[];
  evidenceLinked: boolean;
  passed: boolean;
  plantedGapReason?: string;
}

export interface AccuracyBenchmarkSummary {
  totalScenarios: number;
  negativeControlsTotal: number;
  falsePositivesCount: number;
  falsePositiveRate: number;
  supportedScenariosTotal: number;
  supportedScenariosPassed: number;
  supportedRulesExpected: number;
  supportedRulesCaught: number;
  supportedCatchRate: number;
  knownGapsTotal: number;
  knownGapsConfirmedMissed: number;
  allFindingsEvidenceLinked: boolean;
  results: ScenarioBenchmarkResult[];
}

function createScenarioFetch(scenario: PlantedFaultScenario): typeof fetch {
  const defaultBranch = scenario.defaultBranch ?? "main";
  const repoFiles = scenario.repoFiles ?? {};
  const osvVulnsByPackage = scenario.osvVulnsByPackage ?? {};

  return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;

    if (url.startsWith("https://api.github.com/repos/") && url.includes("/git/trees/")) {
      const tree = Object.keys(repoFiles).map((filePath) => ({ path: filePath, type: "blob" }));
      return new Response(JSON.stringify({ tree }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.startsWith("https://api.github.com/repos/")) {
      return new Response(JSON.stringify({ default_branch: defaultBranch }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.startsWith("https://raw.githubusercontent.com/")) {
      const parsed = new URL(url);
      // URL path: /<owner>/<repo>/<branch>/<filePath...>
      const segments = parsed.pathname.split("/").filter(Boolean);
      const filePath = decodeURIComponent(segments.slice(3).join("/"));
      if (Object.prototype.hasOwnProperty.call(repoFiles, filePath)) {
        return new Response(repoFiles[filePath], { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    }

    if (url === "https://api.osv.dev/v1/querybatch") {
      const bodyText = typeof init?.body === "string" ? init.body : "{}";
      const parsedBody = JSON.parse(bodyText) as {
        queries?: Array<{ package?: { name?: string }; version?: string }>;
      };
      const results = (parsedBody.queries ?? []).map((query) => {
        const key = `${query.package?.name ?? ""}@${query.version ?? ""}`;
        const matches = osvVulnsByPackage[key] ?? [];
        return { vulns: matches.map((m) => ({ id: m.id })) };
      });
      return new Response(JSON.stringify({ results }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url.startsWith("https://api.osv.dev/v1/vulns/")) {
      const id = decodeURIComponent(url.split("/").pop() ?? "");
      for (const [pkgKey, list] of Object.entries(osvVulnsByPackage)) {
        const found = list.find((item) => item.id === id);
        if (found) {
          const atIndex = pkgKey.lastIndexOf("@");
          const pkgName = atIndex > 0 ? pkgKey.slice(0, atIndex) : pkgKey;
          return new Response(
            JSON.stringify({
              id: found.id,
              aliases: found.aliases ?? [],
              summary: found.summary,
              database_specific: { severity: found.severity },
              affected: found.fixedVersion
                ? [
                    {
                      package: { name: pkgName, ecosystem: "npm" },
                      ranges: [{ type: "SEMVER", events: [{ fixed: found.fixedVersion }] }],
                    },
                  ]
                : [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
      }
      return new Response("Not Found", { status: 404 });
    }

    return new Response(`Unexpected URL in benchmark fetch: ${url}`, { status: 500 });
  }) as typeof fetch;
}

function createScenarioHttpTlsOptions(spec?: HttpSimulationSpec): HttpTlsCollectorOptions {
  if (!spec) {
    return {};
  }

  const publicIp = spec.publicIp ?? "93.184.216.34";

  const makeRequestFactory = (isHttps: boolean) => ({
    request(reqOptions: Record<string, unknown>, onResponse?: (res: http.IncomingMessage) => void) {
      const req = new EventEmitter() as http.ClientRequest;
      req.destroy = () => req;
      req.end = () => {
        const lookup = reqOptions.lookup as
          | ((
              host: string,
              opts: { all?: boolean },
              cb: (err: null, addr: string, fam: number) => void
            ) => void)
          | undefined;

        const respond = () => {
          if (spec.errorMessage) {
            req.emit("error", new Error(spec.errorMessage));
            return;
          }

          const res = new EventEmitter() as http.IncomingMessage & {
            socket: {
              getPeerCertificate?: () => {
                valid_to: string;
                issuer: { O: string };
                subject: { CN: string };
              };
            };
          };
          res.statusCode = spec.statusCode;
          res.headers = {};
          res.destroy = () => res;
          if (isHttps && typeof spec.tlsDaysRemaining === "number") {
            const validTo = new Date(
              BENCHMARK_NOW_MS + spec.tlsDaysRemaining * 86_400_000
            ).toUTCString();
            res.socket = {
              getPeerCertificate: () => ({
                valid_to: validTo,
                issuer: { O: "Nightlamp Benchmark CA" },
                subject: { CN: String(reqOptions.hostname ?? "example.com") },
              }),
            } as unknown as typeof res.socket;
          }
          onResponse?.(res);
        };

        if (lookup) {
          lookup(String(reqOptions.hostname), { all: false }, () => respond());
        } else {
          respond();
        }
        return req;
      };
      return req;
    },
  });

  return {
    nowFn: () => BENCHMARK_NOW_MS,
    dnsLookup: async () => [{ address: publicIp, family: 4 }],
    httpLib: makeRequestFactory(false) as unknown as typeof http,
    httpsLib: makeRequestFactory(true) as unknown as typeof https,
  };
}

export async function runAccuracyBenchmark(
  scenarios: PlantedFaultScenario[] = buildPlantedFaultScenarios()
): Promise<AccuracyBenchmarkSummary> {
  const rulesEngine = createDefaultRulesEngine();
  const results: ScenarioBenchmarkResult[] = [];

  for (const scenario of scenarios) {
    const mockFetch = createScenarioFetch(scenario);
    const httpOptions = createScenarioHttpTlsOptions(scenario.httpSpec);
    const registry = createDefaultCollectorRegistry(
      { fetchImpl: mockFetch },
      httpOptions,
      { fetchImpl: mockFetch }
    );

    const pipeline = await runScanPipeline(scenario.input, registry, rulesEngine);
    // Run the deterministic explainer fallback to verify complete scan output without AI.
    const explained = await explainFindings(
      pipeline.evaluation.findings,
      pipeline.evidence,
      { enabled: false }
    );

    const evidenceIdSet = new Set(pipeline.evidence.map((ev) => ev.id));
    const evidenceLinked = explained.findings.every(
      (f) => f.evidenceIds.length > 0 && f.evidenceIds.every((id) => evidenceIdSet.has(id))
    );

    const detectedRuleIds = Array.from(new Set(explained.findings.map((f) => f.ruleId)));
    const expectedSet = new Set(scenario.expectedRuleIds);
    const detectedSet = new Set(detectedRuleIds);

    const missedExpectedRuleIds = scenario.expectedRuleIds.filter((id) => !detectedSet.has(id));
    const unexpectedRuleIds = detectedRuleIds.filter((id) => !expectedSet.has(id));

    const passed =
      pipeline.evaluation.overallStatus === scenario.expectedStatus &&
      missedExpectedRuleIds.length === 0 &&
      unexpectedRuleIds.length === 0 &&
      evidenceLinked;

    results.push({
      id: scenario.id,
      name: scenario.name,
      category: scenario.category,
      expectedStatus: scenario.expectedStatus,
      actualStatus: pipeline.evaluation.overallStatus,
      expectedRuleIds: scenario.expectedRuleIds,
      detectedRuleIds,
      missedExpectedRuleIds,
      unexpectedRuleIds,
      evidenceLinked,
      passed,
      plantedGapReason: scenario.plantedGapReason,
    });
  }

  const negativeResults = results.filter((r) => r.category === "negative_control");
  const falsePositivesCount = negativeResults.filter((r) => r.detectedRuleIds.length > 0).length;

  const supportedResults = results.filter((r) => r.category === "supported_fault");
  const supportedRulesExpected = supportedResults.reduce(
    (sum, r) => sum + r.expectedRuleIds.length,
    0
  );
  const supportedRulesCaught = supportedResults.reduce(
    (sum, r) => sum + (r.expectedRuleIds.length - r.missedExpectedRuleIds.length),
    0
  );

  const knownGapResults = results.filter((r) => r.category === "known_limitation");
  const knownGapsConfirmedMissed = knownGapResults.filter((r) => r.passed).length;

  return {
    totalScenarios: results.length,
    negativeControlsTotal: negativeResults.length,
    falsePositivesCount,
    falsePositiveRate:
      negativeResults.length > 0 ? falsePositivesCount / negativeResults.length : 0,
    supportedScenariosTotal: supportedResults.length,
    supportedScenariosPassed: supportedResults.filter((r) => r.passed).length,
    supportedRulesExpected,
    supportedRulesCaught,
    supportedCatchRate:
      supportedRulesExpected > 0 ? supportedRulesCaught / supportedRulesExpected : 1,
    knownGapsTotal: knownGapResults.length,
    knownGapsConfirmedMissed,
    allFindingsEvidenceLinked: results.every((r) => r.evidenceLinked),
    results,
  };
}

export function formatAccuracyReportMarkdown(summary: AccuracyBenchmarkSummary): string {
  const catchPct = (summary.supportedCatchRate * 100).toFixed(1);
  const fpPct = (summary.falsePositiveRate * 100).toFixed(1);

  const lines: string[] = [
    "# Nightlamp v2 Accuracy & Coverage Benchmark",
    "",
    "Measured by running planted-fault sample apps through `@nightlamp/collectors`, `@nightlamp/rules`, and `@nightlamp/explainer` (AI switched off, deterministic pipeline).",
    "",
    "## Summary Metrics",
    "",
    `| Metric | Measured Result |`,
    `| --- | --- |`,
    `| Total sample scenarios | ${summary.totalScenarios} |`,
    `| Supported fault scenarios passed | ${summary.supportedScenariosPassed} / ${summary.supportedScenariosTotal} |`,
    `| Supported planted fault rules caught | ${summary.supportedRulesCaught} / ${summary.supportedRulesExpected} (${catchPct}%) |`,
    `| Healthy baseline false positives | ${summary.falsePositivesCount} / ${summary.negativeControlsTotal} (${fpPct}%) |`,
    `| Known limitations confirmed missed | ${summary.knownGapsConfirmedMissed} / ${summary.knownGapsTotal} |`,
    `| Every finding linked to evidence | ${summary.allFindingsEvidenceLinked ? "Yes" : "No"} |`,
    "",
    "## What Nightlamp v2 Catches",
    "",
    "| Scenario | Expected Status | Actual Status | Detected Rules |",
    "| --- | --- | --- | --- |",
  ];

  for (const r of summary.results.filter((item) => item.category !== "known_limitation")) {
    const ruleText = r.detectedRuleIds.length > 0 ? r.detectedRuleIds.join(", ") : "_none_";
    lines.push(`| ${r.name} | \`${r.expectedStatus}\` | \`${r.actualStatus}\` | ${ruleText} |`);
  }

  lines.push(
    "",
    "## What Nightlamp v2 Currently Misses (Documented Gaps)",
    "",
    "| Planted Fault Scenario | Observed Status | Why It Is Missed Today |",
    "| --- | --- | --- |"
  );

  for (const r of summary.results.filter((item) => item.category === "known_limitation")) {
    lines.push(`| ${r.name} | \`${r.actualStatus}\` | ${r.plantedGapReason ?? "Not implemented"} |`);
  }

  lines.push("");
  return lines.join("\n");
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const summary = await runAccuracyBenchmark();
  console.log(formatAccuracyReportMarkdown(summary));
  if (
    summary.supportedScenariosPassed !== summary.supportedScenariosTotal ||
    summary.falsePositivesCount > 0 ||
    summary.knownGapsConfirmedMissed !== summary.knownGapsTotal ||
    !summary.allFindingsEvidenceLinked
  ) {
    process.exitCode = 1;
  }
}
