import { test } from "node:test";
import assert from "node:assert/strict";
import { LogCollector, redactLogText, type LogPatternMatch } from "../src/index.js";

test("LogCollector returns not_checked when logs are empty", async () => {
  const collector = new LogCollector();
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: null,
    logs: "   \n  ",
  });
  assert.equal(output.status, "not_checked");
  assert.equal(output.collector, "logs");
});

test("redactLogText strips API keys, JWTs, connection strings, passwords, and emails", () => {
  const raw = [
    "Authorization: Bearer super_secret_bearer_token_12345",
    "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.signature12345",
    "stripe=sk_live_51AbCdEfGhIjKlMnOpQr webhook=whsec_1234567890abcdef",
    "github=ghp_1234567890abcdef1234 google=AIzaSyDummyKey123456789012345",
    "db=postgres://admin:topsecret@db.neon.tech/app user=alice@example.com",
  ].join("\n");

  const redacted = redactLogText(raw);
  for (const secret of [
    "super_secret_bearer_token_12345",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "sk_live_51AbCdEfGhIjKlMnOpQr",
    "whsec_1234567890abcdef",
    "ghp_1234567890abcdef1234",
    "AIzaSyDummyKey123456789012345",
    "topsecret",
    "alice@example.com",
  ]) {
    assert.equal(redacted.includes(secret), false, `Secret leaked: ${secret}`);
  }
});

test("LogCollector detects known failure patterns with redacted samples and line numbers", async () => {
  const collector = new LogCollector();
  const rawLogs = [
    "[ERROR] Stripe webhook signature invalid for user@example.com with whsec_1234567890abcdef",
    "[ERROR] OpenAI API quota exceeded - returning empty response",
    "[ERROR] Supabase column 'user_tier' not found in postgres://admin:pw123@db.internal/prod",
    "[WARN]  axios 0.21.x deprecated - upgrade to v1.x",
  ].join("\n");

  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: null,
    logs: rawLogs,
  });

  assert.equal(output.status, "checked");
  const matches = output.data.matches as LogPatternMatch[];
  const types = matches.map((m) => m.issueType);
  assert.ok(types.includes("BROKEN_WEBHOOK"));
  assert.ok(types.includes("RATE_LIMIT_FAILURE"));
  assert.ok(types.includes("SCHEMA_DRIFT"));
  assert.ok(types.includes("DEPRECATED_DEPENDENCY"));

  const serialized = JSON.stringify(output);
  assert.equal(serialized.includes("whsec_1234567890abcdef"), false);
  assert.equal(serialized.includes("pw123"), false);
  assert.equal(serialized.includes("user@example.com"), false);
});
