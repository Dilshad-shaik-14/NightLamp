import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

test("vercel.json and api/index.js route Nightlamp v2 web and API", async () => {
  const vercelRaw = fs.readFileSync(path.join(repoRoot, "vercel.json"), "utf8");
  const vercelConfig = JSON.parse(vercelRaw) as {
    buildCommand?: string;
    outputDirectory?: string;
    functions?: Record<string, { maxDuration?: number }>;
    rewrites?: Array<{ source?: string; destination?: string }>;
  };

  assert.equal(vercelConfig.buildCommand, "npm run build");
  assert.equal(vercelConfig.outputDirectory, "apps/web/dist");
  assert.equal(vercelConfig.functions?.["api/index.js"]?.maxDuration, 60);
  assert.ok(
    vercelConfig.rewrites?.some(
      (r) => r.source === "/api/(.*)" && r.destination === "/api"
    )
  );

  const entrySource = fs.readFileSync(path.join(repoRoot, "api", "index.js"), "utf8");
  assert.match(entrySource, /apps\/api\/dist\/index\.js/);

  const builtDist = path.join(repoRoot, "apps", "api", "dist", "index.js");
  if (fs.existsSync(builtDist)) {
    const mod = (await import("../../../api/index.js")) as { default?: unknown };
    assert.equal(typeof mod.default, "function");
  }
});
