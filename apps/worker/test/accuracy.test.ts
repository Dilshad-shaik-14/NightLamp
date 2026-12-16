import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  formatAccuracyReportMarkdown,
  runAccuracyBenchmark,
} from "../src/benchmark.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

test("planted-fault benchmark catches 100% of supported rules with 0 false positives", async () => {
  const summary = await runAccuracyBenchmark();

  assert.equal(summary.totalScenarios, 14);
  assert.equal(summary.negativeControlsTotal, 1);
  assert.equal(summary.falsePositivesCount, 0);
  assert.equal(summary.falsePositiveRate, 0);
  assert.equal(summary.supportedScenariosPassed, summary.supportedScenariosTotal);
  assert.equal(summary.supportedRulesCaught, summary.supportedRulesExpected);
  assert.equal(summary.supportedCatchRate, 1);
  assert.equal(summary.knownGapsConfirmedMissed, summary.knownGapsTotal);
  assert.equal(summary.allFindingsEvidenceLinked, true);

  for (const result of summary.results) {
    assert.equal(
      result.passed,
      true,
      `Scenario ${result.id} failed: expected status=${result.expectedStatus} rules=[${result.expectedRuleIds.join(", ")}], got status=${result.actualStatus} rules=[${result.detectedRuleIds.join(", ")}]`
    );
  }
});

test("docs/accuracy-report.md matches live benchmark output", async () => {
  const summary = await runAccuracyBenchmark();
  const expectedMarkdown = formatAccuracyReportMarkdown(summary).trim();
  const reportPath = path.join(repoRoot, "docs", "accuracy-report.md");
  const actualMarkdown = fs.readFileSync(reportPath, "utf8").replace(/\r\n/g, "\n").trim();

  assert.equal(actualMarkdown, expectedMarkdown);
});
