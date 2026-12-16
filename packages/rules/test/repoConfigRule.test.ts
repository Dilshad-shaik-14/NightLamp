import { test } from "node:test";
import assert from "node:assert/strict";
import { RepoConfigRule } from "../src/index.js";

const EVIDENCE_ID = "66666666-6666-4666-8666-666666666666";

test("RepoConfigRule flags committed .env, missing .gitignore, node_modules, EOL Node, and undocumented env vars", () => {
  const rule = new RepoConfigRule();

  const findings = rule.evaluate([
    {
      id: EVIDENCE_ID,
      collector: "repo_config",
      status: "checked",
      summary: "Detected 5 config issues",
      data: {
        committedEnvFiles: [".env"],
        hasGitignore: true,
        envIgnoredInGitignore: false,
        committedNodeModulesCount: 919,
        eolNodeEngine: "18.x",
        undocumentedEnvVars: ["STRIPE_WEBHOOK_SECRET"],
      },
    },
  ]);

  assert.equal(findings.length, 5);
  assert.equal(findings[0].severity, "critical");
  assert.equal(findings[0].ruleId, "committed-env-file");
  assert.deepEqual(findings[0].evidenceIds, [EVIDENCE_ID]);
  assert.ok(findings.some((f) => f.ruleId === "env-not-gitignored"));
  assert.ok(findings.some((f) => f.ruleId === "committed-node-modules"));
  assert.ok(findings.some((f) => f.ruleId === "eol-node-engine" && f.issueType === "DEPRECATED_DEPENDENCY"));
  assert.ok(findings.some((f) => f.ruleId === "undocumented-env-vars" && f.severity === "info"));
});
