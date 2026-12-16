const MODEL_CONFIG = {
  "gemini-3.6-flash": { thinkingLevel: "MINIMAL" },
  "gemini-3.5-flash-lite": { thinkingLevel: "MINIMAL" },
  "gemini-3.8-flash": { thinkingLevel: "LOW" },
};

const DEFAULT_MODEL = "gemini-3.6-flash";
const FALLBACK_ORDER = ["gemini-3.6-flash", "gemini-3.5-flash-lite", "gemini-3.8-flash"];

/**
 * Validate requestedModel against the allow-list and build the fallback sequence.
 */
function resolveModelSequence(requestedModel) {
  const trimmed = typeof requestedModel === "string" ? requestedModel.trim() : "";
  if (trimmed && !Object.hasOwn(MODEL_CONFIG, trimmed)) {
    return { error: "Unsupported model requested.", models: [] };
  }

  const primary = trimmed || DEFAULT_MODEL;
  return {
    error: null,
    models: [primary, ...FALLBACK_ORDER.filter((m) => m !== primary)],
  };
}

module.exports = {
  MODEL_CONFIG,
  DEFAULT_MODEL,
  FALLBACK_ORDER,
  resolveModelSequence,
};
