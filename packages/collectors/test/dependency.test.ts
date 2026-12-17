import { test } from "node:test";
import assert from "node:assert/strict";
import {
  DependencyCollector,
  parseGithubOwnerRepo,
  parsePackageLock,
  parsePinnedPackageJson,
} from "../src/index.js";

test("parsePackageLock extracts deduplicated packages from lockfile v3 and v1", () => {
  const lockV3 = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { name: "demo", version: "1.0.0" },
      "node_modules/lodash": { version: "4.17.20" },
      "node_modules/@scope/pkg": { version: "2.1.0" },
      "node_modules/a/node_modules/lodash": { version: "4.17.20" },
      "node_modules/local-link": { version: "1.0.0", link: true },
    },
  });

  assert.deepEqual(parsePackageLock(lockV3), [
    { name: "lodash", version: "4.17.20" },
    { name: "@scope/pkg", version: "2.1.0" },
  ]);

  const lockV1 = JSON.stringify({
    lockfileVersion: 1,
    dependencies: {
      axios: {
        version: "0.21.1",
        dependencies: {
          "follow-redirects": { version: "1.14.0" },
        },
      },
    },
  });

  assert.deepEqual(parsePackageLock(lockV1), [
    { name: "axios", version: "0.21.1" },
    { name: "follow-redirects", version: "1.14.0" },
  ]);
});

test("parsePinnedPackageJson and parseGithubOwnerRepo validate inputs safely", () => {
  assert.deepEqual(
    parsePinnedPackageJson(
      JSON.stringify({
        dependencies: { lodash: "^4.17.20", bad: "git+https://evil.com/a.git" },
      })
    ),
    [{ name: "lodash", version: "4.17.20" }]
  );

  assert.deepEqual(parseGithubOwnerRepo("https://github.com/org/repo.git"), {
    owner: "org",
    repo: "repo",
  });
  assert.equal(parseGithubOwnerRepo("https://evil.com/github.com/org/repo"), null);
});

test("DependencyCollector returns not_checked when repoUrl is missing", async () => {
  const collector = new DependencyCollector();
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: "https://example.com",
    repoUrl: null,
    logs: "",
  });
  assert.equal(output.status, "not_checked");
  assert.equal(output.collector, "dependency");
});

test("DependencyCollector parses package-lock.json and flags known vulnerable package from OSV", async () => {
  const requestedUrls: string[] = [];
  const fakeFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    requestedUrls.push(url);

    if (url === "https://raw.githubusercontent.com/org/vulnerable-app/HEAD/package-lock.json") {
      return new Response(
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "vulnerable-app", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.20" },
            "node_modules/zod": { version: "4.6.7" },
          },
        }),
        { status: 200 }
      );
    }

    if (url === "https://api.osv.dev/v1/querybatch") {
      const body = JSON.parse(String(init?.body)) as {
        queries: Array<{ package: { name: string }; version: string }>;
      };
      assert.equal(body.queries.length, 2);
      return new Response(
        JSON.stringify({
          results: [{ vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] }, {}],
        }),
        { status: 200 }
      );
    }

    if (url === "https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm") {
      return new Response(
        JSON.stringify({
          id: "GHSA-35jh-r3h4-6jhm",
          aliases: ["CVE-2021-23337"],
          summary: "Command Injection in lodash",
          database_specific: { severity: "HIGH" },
          affected: [
            {
              package: { name: "lodash", ecosystem: "npm" },
              ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
            },
          ],
        }),
        { status: 200 }
      );
    }

    return new Response("Not found", { status: 404 });
  };

  const collector = new DependencyCollector({ fetchImpl: fakeFetch });
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: "https://github.com/org/vulnerable-app",
    logs: "",
  });

  assert.equal(output.status, "checked");
  assert.ok(requestedUrls.includes("https://api.osv.dev/v1/querybatch"));
  assert.equal(output.data.source, "package-lock.json");
  assert.equal(output.data.scannedPackageCount, 2);
  const vulns = output.data.vulnerabilities as Array<Record<string, unknown>>;
  assert.equal(vulns.length, 1);
  assert.deepEqual(vulns[0], {
    packageName: "lodash",
    installedVersion: "4.17.20",
    id: "GHSA-35jh-r3h4-6jhm",
    aliases: ["CVE-2021-23337"],
    severity: "HIGH",
    summary: "Command Injection in lodash",
    fixedVersion: "4.17.21",
  });
});

test("DependencyCollector falls back to package.json when package-lock.json returns 404", async () => {
  const fakeFetch: typeof fetch = async (input) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.endsWith("/package-lock.json")) {
      return new Response("Not found", { status: 404 });
    }
    if (url.endsWith("/package.json")) {
      return new Response(
        JSON.stringify({ dependencies: { express: "5.2.1" } }),
        { status: 200 }
      );
    }
    if (url === "https://api.osv.dev/v1/querybatch") {
      return new Response(JSON.stringify({ results: [{}] }), { status: 200 });
    }
    return new Response("Not found", { status: 404 });
  };

  const collector = new DependencyCollector({ fetchImpl: fakeFetch });
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: "https://github.com/org/clean-app",
    logs: "",
  });

  assert.equal(output.status, "checked");
  assert.equal(output.data.source, "package.json");
  assert.equal(output.data.scannedPackageCount, 1);
  assert.deepEqual(output.data.vulnerabilities, []);
});

test("DependencyCollector discovers and audits nested monorepo package-lock.json when root lockfile is missing", async () => {
  const fakeFetch: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === "https://raw.githubusercontent.com/org/monorepo/HEAD/package-lock.json") {
      return new Response("Not found", { status: 404 });
    }
    if (url === "https://api.github.com/repos/org/monorepo") {
      return new Response(JSON.stringify({ default_branch: "main" }), { status: 200 });
    }
    if (url === "https://api.github.com/repos/org/monorepo/git/trees/main?recursive=1") {
      return new Response(
        JSON.stringify({
          tree: [
            { path: "apps/api/package-lock.json", type: "blob" },
            { path: "apps/web/node_modules/foo/package-lock.json", type: "blob" },
          ],
        }),
        { status: 200 }
      );
    }
    if (url === "https://raw.githubusercontent.com/org/monorepo/main/apps/api/package-lock.json") {
      return new Response(
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "api", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.20" },
          },
        }),
        { status: 200 }
      );
    }
    if (url === "https://api.osv.dev/v1/querybatch") {
      const body = JSON.parse(String(init?.body)) as {
        queries: Array<{ package: { name: string }; version: string }>;
      };
      assert.deepEqual(body.queries, [
        { package: { name: "lodash", ecosystem: "npm" }, version: "4.17.20" },
      ]);
      return new Response(
        JSON.stringify({ results: [{ vulns: [{ id: "GHSA-35jh-r3h4-6jhm" }] }] }),
        { status: 200 }
      );
    }
    if (url === "https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm") {
      return new Response(
        JSON.stringify({
          id: "GHSA-35jh-r3h4-6jhm",
          summary: "Command injection in lodash",
          database_specific: { severity: "HIGH" },
        }),
        { status: 200 }
      );
    }
    return new Response("Not found", { status: 404 });
  };

  const collector = new DependencyCollector({ fetchImpl: fakeFetch });
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: "https://github.com/org/monorepo",
    logs: "",
  });

  assert.equal(output.status, "checked");
  assert.equal(output.data.source, "package-lock.json");
  assert.deepEqual(output.data.sourceFiles, ["apps/api/package-lock.json"]);
  assert.equal((output.data.vulnerabilities as unknown[]).length, 1);
});
