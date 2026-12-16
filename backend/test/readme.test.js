const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { FALLBACK_ORDER } = require("../lib/models");

test("README.md documents current allow-listed models, env vars, and removes outdated v1 claims", () => {
  const readme = fs.readFileSync(path.resolve(__dirname, "../../README.md"), "utf8");

  for (const model of FALLBACK_ORDER) {
    assert.ok(readme.includes(model), `README.md should document model ${model}`);
  }
  assert.doesNotMatch(readme, /gemini-2\.5-flash/);
  assert.doesNotMatch(readme, /gemini-2\.0-flash-lite/);
  assert.doesNotMatch(readme, /never crashes/i);
  assert.doesNotMatch(readme, /export JSON/i);
  assert.doesNotMatch(readme, /reads your entire stack/i);

  for (const envVar of ["GEMINI_API_KEY", "ALLOWED_ORIGINS", "RATE_LIMIT_MAX", "TRUST_PROXY"]) {
    assert.ok(readme.includes(envVar), `README.md should document ${envVar}`);
  }
});
