import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

interface VercelServicesConfig {
  services?: Record<
    string,
    {
      root?: string;
      framework?: string;
      entrypoint?: string;
      buildCommand?: string;
      functions?: Record<string, { maxDuration?: number }>;
    }
  >;
  rewrites?: Array<{
    source?: string;
    destination?: string | { service?: string };
  }>;
  buildCommand?: string;
  outputDirectory?: string;
  functions?: unknown;
}

test("vercel.json configures multi-service deployment for Nightlamp v2 api and web", async () => {
  const vercelRaw = fs.readFileSync(path.join(repoRoot, "vercel.json"), "utf8");
  const vercelConfig = JSON.parse(vercelRaw) as VercelServicesConfig;

  // In services mode, build/runtime keys belong inside individual services, not top-level.
  assert.equal(vercelConfig.buildCommand, undefined);
  assert.equal(vercelConfig.outputDirectory, undefined);
  assert.equal(vercelConfig.functions, undefined);

  assert.equal(vercelConfig.services?.api?.root, "apps/api");
  assert.equal(vercelConfig.services?.api?.framework, "express");
  assert.equal(vercelConfig.services?.api?.entrypoint, "src/index.ts");
  assert.equal(vercelConfig.services?.api?.functions?.["src/index.ts"]?.maxDuration, 60);
  assert.equal(
    fs.existsSync(path.join(repoRoot, "apps", "api", "src", "index.ts")),
    true
  );

  assert.equal(vercelConfig.services?.web?.root, "apps/web");
  assert.equal(vercelConfig.services?.web?.framework, "vite");

  // Legacy v1 backend should not be routed or exposed.
  assert.equal(vercelConfig.services?.backend, undefined);

  assert.deepEqual(vercelConfig.rewrites, [
    { source: "/api/(.*)", destination: { service: "api" } },
    { source: "/(.*)", destination: { service: "web" } },
  ]);

  const builtDist = path.join(repoRoot, "apps", "api", "dist", "index.js");
  if (fs.existsSync(builtDist)) {
    const mod = (await import("../dist/index.js")) as { default?: unknown };
    assert.equal(typeof mod.default, "function");
  }
});
