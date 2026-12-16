import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

test("GitHub Actions CI workflow runs build, typecheck, lint, migrations, and tests on every push", () => {
  const workflowPath = path.join(repoRoot, ".github", "workflows", "ci.yml");
  const yaml = fs.readFileSync(workflowPath, "utf8");

  assert.match(yaml, /^on:\s*\r?\n\s+push:/m);
  assert.match(yaml, /postgres:16-alpine/);
  assert.match(yaml, /npm ci/);
  assert.match(yaml, /npm run build/);
  assert.match(yaml, /npm run typecheck/);
  assert.match(yaml, /npm run lint/);
  assert.match(yaml, /npm run migrate --workspace=@nightlamp\/db/);
  assert.match(yaml, /npm test/);
  assert.match(yaml, /npm audit --omit=dev/);
});
