import { test } from "node:test";
import assert from "node:assert/strict";
import { LogPatternRule } from "../src/index.js";

const EVIDENCE_ID = "55555555-5555-4555-8555-555555555555";

test("LogPatternRule converts matched log signals into evidence-linked findings", () => {
  const rule = new LogPatternRule();

  assert.deepEqual(
    rule.evaluate([
      {
        id: EVIDENCE_ID,
        collector: "logs",
        status: "not_checked",
        summary: "No logs provided.",
        data: {},
      },
    ]),
    []
  );

  const findings = rule.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "logs",
      status: "checked",
      summary: "Matched 2 signals",
      data: {
        lineCount: 3,
        matches: [
          {
            issueType: "BROKEN_WEBHOOK",
            matchCount: 1,
            lineNumbers: [1],
            samples: ["[ERROR] Stripe webhook signature invalid"],
          },
          {
            issueType: "RATE_LIMIT_FAILURE",
            matchCount: 2,
            lineNumbers: [2, 3],
            samples: ["[ERROR] OpenAI quota exceeded"],
          },
        ],
      },
    },
  ]);

  assert.equal(findings.length, 2);
  assert.equal(findings[0].severity, "critical");
  assert.equal(findings[0].issueType, "BROKEN_WEBHOOK");
  assert.deepEqual(findings[0].evidenceIds, [EVIDENCE_ID]);
  assert.equal(findings[1].severity, "warning");
  assert.equal(findings[1].issueType, "RATE_LIMIT_FAILURE");
  assert.match(findings[1].templateExplanation, /line\(s\) 2, 3/);
});
