const MAX_URL_LENGTH = 2048;
const MAX_REPO_LENGTH = 500;
const MAX_LOGS_LENGTH = 8000;

/**
 * Normalize and validate an http(s) URL string.
 * Rejects non-http(s) schemes (e.g. ftp:, file:, javascript:) and malformed URLs.
 */
function parseHttpUrl(rawValue, fieldName, maxLength = MAX_URL_LENGTH) {
  const trimmed = rawValue.trim();
  if (!trimmed) return { value: "", error: null };

  if (trimmed.length > maxLength) {
    return { value: null, error: `${fieldName} exceeds maximum length of ${maxLength} characters.` };
  }

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  if (hasScheme && !/^https?:\/\//i.test(trimmed)) {
    return { value: null, error: `${fieldName} must use http:// or https://.` };
  }
  if (!hasScheme && (trimmed.startsWith("//") || trimmed.startsWith("://"))) {
    return { value: null, error: `${fieldName} is not a valid URL.` };
  }

  const candidate = hasScheme ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { value: null, error: `${fieldName} is not a valid URL.` };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { value: null, error: `${fieldName} must use http:// or https://.` };
  }
  if (!parsed.hostname || parsed.username || parsed.password) {
    return { value: null, error: `${fieldName} is not a valid URL.` };
  }

  return { value: parsed.href, error: null };
}

/**
 * Parse and strictly validate a GitHub repository URL (github.com/<owner>/<repo>).
 * Strips an optional trailing .git suffix so git clone URLs also work.
 */
function parseGithubRepo(rawRepo) {
  const parsed = parseHttpUrl(rawRepo, "repo", MAX_REPO_LENGTH);
  if (parsed.error) return { value: null, rawPackageJsonUrl: null, error: parsed.error };
  if (!parsed.value) return { value: "", rawPackageJsonUrl: "", error: null };

  const url = new URL(parsed.value);
  const host = url.hostname.toLowerCase();
  if (host !== "github.com" && host !== "www.github.com") {
    return { value: null, rawPackageJsonUrl: null, error: "repo must be a valid github.com/<owner>/<repo> URL." };
  }

  const segments = url.pathname.split("/").filter(Boolean);
  if (segments.length < 2) {
    return { value: null, rawPackageJsonUrl: null, error: "repo must include both owner and repository name." };
  }

  const owner = segments[0];
  const repoName = segments[1].replace(/\.git$/i, "");
  const validSlug = /^[A-Za-z0-9_.-]+$/;
  if (
    !validSlug.test(owner) ||
    !validSlug.test(repoName) ||
    owner === "." ||
    owner === ".." ||
    repoName === "." ||
    repoName === ".."
  ) {
    return { value: null, rawPackageJsonUrl: null, error: "repo contains an invalid owner or repository name." };
  }

  return {
    value: `https://github.com/${owner}/${repoName}`,
    rawPackageJsonUrl: `https://raw.githubusercontent.com/${owner}/${repoName}/HEAD/package.json`,
    error: null,
  };
}

/**
 * Validate the POST /api/analyze request body shape, field types, and protocols.
 */
function validateAnalyzeBody(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { error: "Request body must be a JSON object." };
  }

  const stringFields = ["url", "repo", "logs", "model"];
  for (const field of stringFields) {
    const val = body[field];
    if (val !== undefined && val !== null && typeof val !== "string") {
      return { error: `Field '${field}' must be a string.` };
    }
  }

  const rawUrl = typeof body.url === "string" ? body.url.trim() : "";
  const rawRepo = typeof body.repo === "string" ? body.repo.trim() : "";
  const rawLogs = typeof body.logs === "string" ? body.logs.trim() : "";

  if (!rawUrl && !rawRepo && !rawLogs) {
    return { error: "Provide at least one input." };
  }

  const parsedUrl = parseHttpUrl(rawUrl, "url", MAX_URL_LENGTH);
  if (parsedUrl.error) return { error: parsedUrl.error };

  const parsedRepo = parseGithubRepo(rawRepo);
  if (parsedRepo.error) return { error: parsedRepo.error };

  return {
    error: null,
    data: {
      url: parsedUrl.value,
      repo: parsedRepo.value,
      rawPackageJsonUrl: parsedRepo.rawPackageJsonUrl,
      logs: typeof body.logs === "string" ? body.logs.slice(0, MAX_LOGS_LENGTH) : "",
      model: typeof body.model === "string" ? body.model.trim() : "",
    },
  };
}

module.exports = {
  MAX_LOGS_LENGTH,
  parseHttpUrl,
  parseGithubRepo,
  validateAnalyzeBody,
};
