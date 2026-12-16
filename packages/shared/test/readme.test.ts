import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

test("README.md accurately documents v2 architecture, models, env vars, credits, and accuracy report", () => {
  const readme = fs.readFileSync(path.join(repoRoot, "README.md"), "utf8");

  for (const requiredText of [
    "DATABASE_URL",
    "GEMINI_API_KEY",
    "ALLOWED_ORIGINS",
    "RATE_LIMIT_MAX",
    "TRUST_PROXY",
    "gemini-3.6-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.8-flash",
    "docs/accuracy-report.md",
    "React Bits",
    "apps/web",
    "apps/api",
    "apps/worker",
  ]) {
    assert.ok(readme.includes(requiredText), `README.md is missing "${requiredText}"`);
  }

  for (const staleClaim of ["gemini-2.0-flash", "never crashes", "entire stack"]) {
    assert.ok(
      !readme.toLowerCase().includes(staleClaim),
      `README.md contains stale v1 claim "${staleClaim}"`
    );
  }
});
