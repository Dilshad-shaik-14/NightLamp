import { test } from "node:test";
import assert from "node:assert/strict";
import type { Collector } from "@nightlamp/shared";
import { CollectorRegistry, createNotCheckedOutput } from "../src/index.js";

test("CollectorRegistry runs collectors uniformly and converts errors to error evidence", async () => {
  const registry = new CollectorRegistry();

  const skippedCollector: Collector = {
    name: "http_tls",
    async collect() {
      return createNotCheckedOutput("http_tls", "No URL supplied.");
    },
  };

  const failingCollector: Collector = {
    name: "dependency",
    async collect() {
      throw new Error("OSV unavailable");
    },
  };

  registry.register(skippedCollector).register(failingCollector);

  const evidence = await registry.runAll({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: null,
    logs: "",
  });

  assert.equal(evidence.length, 2);
  assert.equal(evidence[0].status, "not_checked");
  assert.equal(evidence[1].status, "error");
  assert.match(evidence[1].summary, /OSV unavailable/);
});
