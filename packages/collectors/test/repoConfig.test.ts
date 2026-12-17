import { test } from "node:test";
import assert from "node:assert/strict";
import {
  extractProcessEnvVars,
  isCommittedEnvPath,
  isEolNodeVersion,
  RepoConfigCollector,
} from "../src/index.js";

test("RepoConfigCollector returns not_checked when repoUrl is missing", async () => {
  const collector = new RepoConfigCollector();
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: null,
    logs: "",
  });
  assert.equal(output.status, "not_checked");
  assert.equal(output.collector, "repo_config");
});

test("Helper functions detect committed .env files, EOL Node versions, and process.env keys", () => {
  assert.equal(isCommittedEnvPath(".env"), true);
  assert.equal(isCommittedEnvPath("backend/.env"), true);
  assert.equal(isCommittedEnvPath(".env.example"), false);

  assert.equal(isEolNodeVersion(">=18"), true);
  assert.equal(isEolNodeVersion(">=20"), false);

  assert.deepEqual(
    extractProcessEnvVars("const a = process.env.STRIPE_KEY; const b = process.env.NODE_ENV;"),
    ["STRIPE_KEY"]
  );
});

test("RepoConfigCollector detects committed .env, node_modules, EOL Node, and undocumented env vars", async () => {
  const fakeFetch: typeof fetch = async (input) => {
    const url = typeof input === "string" ? input : input.toString();

    if (url === "https://api.github.com/repos/org/risky-app") {
      return new Response(JSON.stringify({ default_branch: "main" }), { status: 200 });
    }
    if (url === "https://api.github.com/repos/org/risky-app/git/trees/main?recursive=1") {
      return new Response(
        JSON.stringify({
          tree: [
            { path: "backend/.env", type: "blob" },
            { path: ".env.example", type: "blob" },
            { path: "node_modules/lodash/index.js", type: "blob" },
            { path: "src/server.ts", type: "blob" },
          ],
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/.gitignore")) {
      return new Response("dist\n", { status: 200 });
    }
    if (url.endsWith("/package.json")) {
      return new Response(JSON.stringify({ engines: { node: "18.x" } }), { status: 200 });
    }
    if (url.endsWith("/.env.example")) {
      return new Response("DATABASE_URL=\n", { status: 200 });
    }
    if (url.endsWith("/src/server.ts")) {
      return new Response(
        "const db = process.env.DATABASE_URL; const key = process.env.GEMINI_API_KEY;",
        { status: 200 }
      );
    }
    return new Response("Not found", { status: 404 });
  };

  const collector = new RepoConfigCollector({ fetchImpl: fakeFetch });
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: "https://github.com/org/risky-app",
    logs: "",
  });

  assert.equal(output.status, "checked");
  assert.deepEqual(output.data.committedEnvFiles, ["backend/.env"]);
  assert.equal(output.data.committedNodeModulesCount, 1);
  assert.equal(output.data.envIgnoredInGitignore, false);
  assert.equal(output.data.eolNodeEngine, "18.x");
  assert.deepEqual(output.data.undocumentedEnvVars, ["GEMINI_API_KEY"]);
});

test("RepoConfigCollector detects import.meta.env keys and inspects beyond 8 source files", async () => {
  const tree = [
    { path: ".gitignore", type: "blob" },
    { path: ".env.example", type: "blob" },
    { path: "package.json", type: "blob" },
    { path: "src/f01.ts", type: "blob" },
    ...Array.from({ length: 8 }, (_, idx) => ({
      path: `src/f0${idx + 2}.ts`,
      type: "blob",
    })),
    { path: "src/f10_late.ts", type: "blob" },
  ];

  const fakeFetch: typeof fetch = async (input) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === "https://api.github.com/repos/org/vite-monorepo") {
      return new Response(JSON.stringify({ default_branch: "main" }), { status: 200 });
    }
    if (url === "https://api.github.com/repos/org/vite-monorepo/git/trees/main?recursive=1") {
      return new Response(JSON.stringify({ tree }), { status: 200 });
    }
    if (url.endsWith("/.gitignore")) {
      return new Response(".env\n", { status: 200 });
    }
    if (url.endsWith("/package.json")) {
      return new Response(JSON.stringify({ engines: { node: ">=22" } }), { status: 200 });
    }
    if (url.endsWith("/.env.example")) {
      return new Response("PUBLIC_URL=\n", { status: 200 });
    }
    if (url.endsWith("/src/f01.ts")) {
      return new Response(
        "const mode = import.meta.env.MODE; const tok = import.meta.env.VITE_MAP_TOKEN;",
        { status: 200 }
      );
    }
    if (url.endsWith("/src/f10_late.ts")) {
      return new Response("export const late = process.env.LATE_API_SECRET;", { status: 200 });
    }
    if (/\/src\/f0\d\.ts$/.test(url)) {
      return new Response("export const ok = true;", { status: 200 });
    }
    return new Response("Not found", { status: 404 });
  };

  const collector = new RepoConfigCollector({ fetchImpl: fakeFetch });
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: "https://github.com/org/vite-monorepo",
    logs: "",
  });

  assert.equal(output.status, "checked");
  assert.deepEqual(output.data.undocumentedEnvVars, ["LATE_API_SECRET", "VITE_MAP_TOKEN"]);
});
