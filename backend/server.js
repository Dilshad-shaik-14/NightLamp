const path = require("path");
require("dotenv").config({ path: path.join(__dirname, ".env"), quiet: true });
const express = require("express");
const cors = require("cors");
const { rateLimit } = require("express-rate-limit");
const { validateAnalyzeBody } = require("./lib/validation");
const { safeFetch } = require("./lib/ssrf");
const { MODEL_CONFIG, resolveModelSequence } = require("./lib/models");

function parseAllowedOrigins(override) {
  let origins;
  if (Array.isArray(override)) {
    origins = override.map((o) => o.trim()).filter(Boolean);
  } else {
    const raw = process.env.ALLOWED_ORIGINS;
    origins =
      raw && raw.trim()
        ? raw.split(",").map((o) => o.trim()).filter(Boolean)
        : ["http://localhost:5173"];

    if (process.env.VERCEL) {
      for (const vercelHost of [
        process.env.VERCEL_URL,
        process.env.VERCEL_BRANCH_URL,
        process.env.VERCEL_PROJECT_PRODUCTION_URL,
      ]) {
        const clean = (vercelHost || "").trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "");
        if (clean) origins.push(`https://${clean}`);
      }
    }
  }
  return origins;
}

function isSameOriginOnVercel(req, origin) {
  if (!process.env.VERCEL) return false;
  const secFetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (secFetchSite && secFetchSite !== "same-origin") return false;
  const forwardedHost = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim();
  const host = forwardedHost || String(req.headers.host || "").split(",")[0].trim();
  if (!host) return false;
  return origin === `${req.protocol}://${host}`;
}

function parseTrustProxy(override) {
  if (override !== undefined) return override === true ? 1 : override;
  const raw = process.env.TRUST_PROXY;
  if (raw !== undefined && raw.trim() !== "") {
    if (raw.trim().toLowerCase() === "false") return false;
    const hops = Number(raw);
    if (Number.isInteger(hops) && hops > 0) return hops;
    return false;
  }
  return process.env.VERCEL ? 1 : false;
}

const SYSTEM_PROMPT = `You are Nightlamp, an expert diagnostic engine for AI-built and no-code applications.
You specialize in identifying these exact failure patterns:

1. BROKEN_WEBHOOK — webhook endpoints returning errors, wrong payload format, missing auth headers
2. EXPIRED_TOKEN — OAuth tokens, API keys, JWT tokens that have expired or will expire soon  
3. DEPRECATED_DEPENDENCY — npm/pip packages with breaking version changes, sunset API versions
4. SCHEMA_DRIFT — database schema changes that break existing queries or integrations
5. RATE_LIMIT_FAILURE — API calls hitting rate limits, silent 429 errors, quota exhaustion
6. SILENT_API_FAILURE — integrations that return 200 but with error payloads or empty responses

Analyze the provided app information and return ONLY valid JSON — no markdown, no explanation outside the JSON.

Return this exact schema:
{
  "app_name": "string — infer from URL or use 'Unknown App'",
  "overall_status": "healthy | warning | critical",
  "modules": [
    {
      "name": "string",
      "status": "green | yellow | red",
      "issue_type": "BROKEN_WEBHOOK | EXPIRED_TOKEN | DEPRECATED_DEPENDENCY | SCHEMA_DRIFT | RATE_LIMIT_FAILURE | SILENT_API_FAILURE | null",
      "headline": "string — max 10 words, plain English",
      "explanation": "string — 2-3 sentences, non-technical",
      "fix_steps": ["step 1", "step 2", "step 3"],
      "code_patch": "string or null",
      "estimated_fix_time": "string or null",
      "severity": "critical | warning | info"
    }
  ],
  "summary": "string — 1 sentence for the founder"
}

Always return 4-7 modules. Include both healthy and broken modules.
Be specific and actionable. Write like you're talking to a non-technical founder.`;

function createApp(options = {}) {
  const app = express();
  const allowedOriginSet = new Set(parseAllowedOrigins(options.allowedOrigins));
  const trustProxy = parseTrustProxy(options.trustProxy);
  app.set("trust proxy", trustProxy);

  app.use((req, res, next) =>
    cors({
      origin(origin, callback) {
        if (!origin || allowedOriginSet.has(origin) || isSameOriginOnVercel(req, origin)) {
          return callback(null, true);
        }
        return callback(Object.assign(new Error("CORS origin not allowed."), { status: 403 }));
      },
    })(req, res, next)
  );

  app.use(express.json({ limit: "64kb" }));

  // Return clean JSON errors for CORS rejections and malformed/oversized JSON bodies.
  app.use((err, req, res, next) => {
    if (err && err.status === 403) {
      return res.status(403).json({ error: err.message });
    }
    if (err && err.type === "entity.too.large") {
      return res.status(413).json({ error: "Request body too large." });
    }
    if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
      return res.status(400).json({ error: "Invalid JSON body." });
    }
    return next(err);
  });

  const analyzeLimiter = rateLimit({
    windowMs: options.rateLimitWindowMs ?? 15 * 60 * 1000,
    limit: options.rateLimitMax ?? (Number(process.env.RATE_LIMIT_MAX) || 20),
    standardHeaders: "draft-8",
    legacyHeaders: false,
    validate: { xForwardedForHeader: Boolean(trustProxy) },
    message: { error: "Too many requests. Please try again later." },
  });

  app.get("/api/health", (req, res) => {
    res.json({ status: "ok", gemini: !!process.env.GEMINI_API_KEY });
  });

  const fetchImpl = options.geminiFetch || globalThis.fetch;
  const safeFetchImpl = options.safeFetchImpl || safeFetch;
  const geminiTimeoutMs = options.geminiTimeoutMs ?? 15000;

  app.post("/api/analyze", analyzeLimiter, async (req, res) => {
    try {
    const validation = validateAnalyzeBody(req.body);
    if (validation.error) {
      return res.status(400).json({ error: validation.error });
    }

    const { url, repo, rawPackageJsonUrl, logs: safeLogs, model: requestedModel } = validation.data;
    const modelChoice = resolveModelSequence(requestedModel);
    if (modelChoice.error) {
      return res.status(400).json({ error: modelChoice.error });
    }

    const key = process.env.GEMINI_API_KEY;
    if (!key) {
      return res.status(503).json({ error: "Gemini API key is not configured on the server." });
    }

    // 1. Ping the URL (SSRF-safe, pinned IP, manual redirect validation, status-only)
    let urlStatus = "";
    if (url) {
      try {
        const start = Date.now();
        const ping = await safeFetchImpl(url, { timeoutMs: 5000, maxRedirects: 3, readBody: false });
        urlStatus = `URL responded with HTTP ${ping.status} in ~${Date.now() - start}ms`;
      } catch (e) {
        urlStatus = `URL is unreachable: ${e.message}`;
      }
    }

    // 2. Read GitHub package.json (SSRF-safe, strict github.com host, HEAD branch, 256KB body limit)
    let packageJsonData = "";
    if (rawPackageJsonUrl) {
      try {
        const pkgRes = await safeFetchImpl(rawPackageJsonUrl, { timeoutMs: 5000, maxRedirects: 3 });
        if (pkgRes.status >= 200 && pkgRes.status < 300) {
          packageJsonData = pkgRes.text.slice(0, 3000);
        }
      } catch {
        // Ignore unreachable/missing package.json cleanly
      }
    }

    const userMessage = `ANALYZE THIS APP:

URL: ${url || "not provided"}
URL STATUS: ${urlStatus || "not checked"}
GITHUB REPO: ${repo || "not provided"}
${packageJsonData ? `PACKAGE_JSON:\n${packageJsonData}\n` : ""}
ERROR LOGS:
${safeLogs || "not provided"}

Return only a valid JSON health report. No markdown fences, no explanation.`;

    // 3. Try allow-listed Gemini 3 models in order — fallback if quota hit
    let geminiRes = null;
    let data = {};
    let lastErrorMessage = "";

    for (const model of modelChoice.models) {
      const { thinkingLevel } = MODEL_CONFIG[model];
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), geminiTimeoutMs);
      try {
        geminiRes = await fetchImpl(
          `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "x-goog-api-key": key,
            },
            signal: controller.signal,
            body: JSON.stringify({
              system_instruction: { parts: [{ text: SYSTEM_PROMPT }] },
              contents: [{ parts: [{ text: userMessage }] }],
              generationConfig: {
                temperature: 0.3,
                maxOutputTokens: 2048,
                thinkingConfig: { thinkingLevel },
              },
            }),
          }
        );
        data = await geminiRes.json().catch(() => ({}));
        if (geminiRes.ok) {
          console.log(`Used model: ${model}`);
          break;
        }
        lastErrorMessage = data.error?.message || `Upstream HTTP ${geminiRes.status}`;
        console.log(`Model ${model} failed: ${lastErrorMessage}`);
      } catch (e) {
        geminiRes = null;
        lastErrorMessage =
          e.name === "AbortError" ? `Gemini request timed out after ${geminiTimeoutMs}ms` : e.message;
        console.log(`Model ${model} failed: ${lastErrorMessage}`);
      } finally {
        clearTimeout(timer);
      }
    }

    if (!geminiRes || !geminiRes.ok) {
      return res.status(502).json({ error: lastErrorMessage || "All models failed" });
    }

    let text = data.candidates?.[0]?.content?.parts?.[0]?.text || "";

    // 4. Aggressive JSON extraction — handles thinking text, fences, preamble
    const jsonMatch = text.match(/\{[\s\S]*\}/);
    if (!jsonMatch) throw new SyntaxError("No JSON object found in response");
    text = jsonMatch[0];

    const parsed = JSON.parse(text);
    // Strip markdown links from app_name (e.g., [httpstat.us](...) -> httpstat.us)
    if (parsed.app_name) {
      parsed.app_name = parsed.app_name.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1');
    }
    res.json(parsed);

  } catch (err) {
    if (err instanceof SyntaxError) {
      console.error("JSON parse failed:", err.message);
      return res.status(502).json({ error: "Gemini returned invalid JSON", raw: err.message });
    }
    console.error("Server Error:", err.message);
    res.status(500).json({ error: err.message });
  }
});

  return app;
}

const app = createApp();
app.createApp = createApp;

const PORT = process.env.PORT || 5000;
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Nightlamp backend running on http://localhost:${PORT}`);
    console.log(`Gemini key loaded: ${!!process.env.GEMINI_API_KEY}`);
  });
}

module.exports = app;
