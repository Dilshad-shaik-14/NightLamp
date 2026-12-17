import { test } from "node:test";
import assert from "node:assert/strict";
import { redactLogText, redactUrlSecrets } from "../src/index.js";

test("redactUrlSecrets strips embedded passwords and sensitive query tokens while keeping public URL intact", () => {
  assert.equal(
    redactUrlSecrets("https://alice:supersecret@example.com/health?token=abc123&env=prod&api_key=xyz987"),
    "https://example.com/health?token=REDACTED&env=prod&api_key=REDACTED"
  );

  assert.equal(
    redactUrlSecrets("https://ghp_1234567890abcdef@github.com/org/repo?secret=topsecret"),
    "https://github.com/org/repo?secret=REDACTED"
  );

  assert.equal(
    redactUrlSecrets("https://example.com/status?page=2"),
    "https://example.com/status?page=2"
  );

  assert.equal(redactUrlSecrets(null), null);
  assert.equal(redactUrlSecrets("   "), null);
  assert.match(redactLogText("Bearer abc.def.ghi"), /Bearer \[REDACTED\]/);
});
