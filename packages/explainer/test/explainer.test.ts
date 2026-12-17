import { test } from "node:test";
import assert from "node:assert/strict";
import type { DraftFinding, EvidenceRecord } from "@nightlamp/shared";
import { explainFinding, explainFindings } from "../src/index.js";

const EVIDENCE_ID = "22222222-2222-4222-8222-222222222222";

const sampleEvidence: EvidenceRecord[] = [
  {
    id: EVIDENCE_ID,
    collector: "logs",
    status: "checked",
    summary: "Matched BROKEN_WEBHOOK for Bearer secret_token_123456",
    data: {
      redactedExcerpt: "Webhook failed with Bearer secret_token_123456",
    },
  },
];

const sampleFinding: DraftFinding = {
  evidenceIds: [EVIDENCE_ID],
  ruleId: "log-pattern-match:broken_webhook",
  issueType: "BROKEN_WEBHOOK",
  severity: "critical",
  title: "Webhook verification failed",
  templateExplanation: "Template explanation for broken webhook.",
  templateRemediation: ["Update webhook signing secret."],
};

test("explainFindings returns deterministic template text when Gemini is switched off", async () => {
  let called = false;
  const res = await explainFindings([sampleFinding], sampleEvidence, {
    enabled: false,
    apiKey: "placeholder-key",
    fetchImpl: async () => {
      called = true;
      throw new Error("Should not call Gemini when disabled");
    },
  });

  assert.equal(called, false);
  assert.equal(res.aiAvailable, false);
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].aiGenerated, false);
  assert.equal(res.findings[0].explanation, sampleFinding.templateExplanation);
  assert.deepEqual(res.findings[0].remediation, sampleFinding.templateRemediation);
});

test("explainFinding redacts prompt input, uses structured output + x-goog-api-key, and validates response", async () => {
  let sentBody = "";
  let sentHeaders: Record<string, string> = {};
  let sentUrl = "";

  const result = await explainFinding(sampleFinding, sampleEvidence, {
    apiKey: "placeholder-key",
    fetchImpl: async (input, init) => {
      sentUrl = typeof input === "string" ? input : input.toString();
      sentHeaders = (init?.headers ?? {}) as Record<string, string>;
      sentBody = String(init?.body ?? "");
      return new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: JSON.stringify({
                      explanation: "Your webhook rejected requests because the signature did not match.",
                      remediation: ["Copy the signing secret from Stripe into your env vars."],
                    }),
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 }
      );
    },
  });

  assert.equal(
    sentUrl,
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent"
  );
  assert.equal(sentHeaders["x-goog-api-key"], "placeholder-key");
  assert.equal(sentBody.includes("secret_token_123456"), false);
  assert.match(sentBody, /<EVIDENCE_DATA>/);
  assert.match(sentBody, /"responseMimeType":"application\/json"/);
  assert.equal(result.aiGenerated, true);
  assert.match(result.explanation, /signature did not match/);
});

test("explainFinding falls back to template text on invalid JSON, schema failure, or timeout", async () => {
  // Invalid schema output from Gemini (empty remediation array)
  const badSchema = await explainFinding(sampleFinding, sampleEvidence, {
    apiKey: "placeholder-key",
    models: ["gemini-3.6-flash"],
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: JSON.stringify({ explanation: "Valid text here.", remediation: [] }),
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 }
      ),
  });
  assert.equal(badSchema.aiGenerated, false);
  assert.equal(badSchema.explanation, sampleFinding.templateExplanation);

  // Hanging / timeout fallback
  const timedOut = await explainFinding(sampleFinding, sampleEvidence, {
    apiKey: "placeholder-key",
    timeoutMs: 25,
    models: ["gemini-3.6-flash"],
    fetchImpl: (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new Error("Aborted"));
        });
      }),
  });
  assert.equal(timedOut.aiGenerated, false);
  assert.deepEqual(timedOut.remediation, sampleFinding.templateRemediation);
});

test("explainFinding handles oversized evidence payloads (>3000 chars) without throwing JSON slice SyntaxError", async () => {
  const largeEvidence: EvidenceRecord[] = [
    {
      id: EVIDENCE_ID,
      collector: "dependency",
      status: "checked",
      summary: "Found vulnerabilities across many packages",
      data: {
        longPayload: "Bearer secret_token_abc ".repeat(200),
      },
    },
  ];

  const result = await explainFinding(sampleFinding, largeEvidence, {
    apiKey: "placeholder-key",
    models: ["gemini-3.6-flash"],
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: JSON.stringify({
                      explanation: "Detected a large dependency payload issue cleanly.",
                      remediation: ["Upgrade affected dependencies."],
                    }),
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 }
      ),
  });

  assert.equal(result.aiGenerated, true);
  assert.match(result.explanation, /large dependency payload/);
});
