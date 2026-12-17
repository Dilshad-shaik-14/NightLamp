const SENSITIVE_QUERY_PARAM =
  /^(?:token|access_?token|refresh_?token|id_?token|auth|authorization|api_?key|apikey|key|secret|client_?secret|private_?key|password|passwd|pwd|sig|signature|x-amz-signature|x-amz-security-token|x-amz-credential|sas|sv|session|session_?id|jwt|bearer|code)$/i;

const SECRET_VALUE_PATTERN =
  /^(?:Bearer\s+|eyJ[A-Za-z0-9_-]{8,}\.|(?:sk_live|sk_test|rk_live|rk_test|whsec)_[A-Za-z0-9]{8,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AIza[0-9A-Za-z\-_]{16,}|AKIA[0-9A-Z]{16}|sk-(?:proj-)?[A-Za-z0-9\-_]{16,})/i;

/**
 * Redacts API keys, tokens, credentials, connection strings, and emails from raw log text.
 */
export function redactLogText(rawText: string): string {
  return rawText
    .replace(/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, "[REDACTED_JWT]")
    .replace(/\b(?:sk_live|sk_test|rk_live|rk_test|whsec)_[A-Za-z0-9]{8,}\b/g, "[REDACTED_STRIPE_KEY]")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{10,}\b/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/\bAIza[0-9A-Za-z\-_]{16,}\b/g, "[REDACTED_GOOGLE_KEY]")
    .replace(/\bsk-(?:proj-)?[A-Za-z0-9\-_]{16,}\b/g, "[REDACTED_API_KEY]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]")
    .replace(
      /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?):\/\/[^\s"'`]+/gi,
      "$1://[REDACTED_URL]"
    )
    .replace(
      /\b(password|passwd|secret|token|api_?key|signing_secret|authorization)\s*[:=]\s*([^\s,;]+)/gi,
      "$1=[REDACTED]"
    )
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]");
}

/**
 * Removes embedded URL credentials (`user:pass@`) and sensitive query parameters
 * before storing or displaying `url` / `repoUrl`.
 */
export function redactUrlSecrets(rawUrl: string): string;
export function redactUrlSecrets(rawUrl: null | undefined): null;
export function redactUrlSecrets(rawUrl: string | null | undefined): string | null;
export function redactUrlSecrets(rawUrl: string | null | undefined): string | null {
  if (rawUrl === null || rawUrl === undefined) return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  try {
    const parsed = new URL(trimmed);
    parsed.username = "";
    parsed.password = "";

    for (const [key, value] of Array.from(parsed.searchParams.entries())) {
      if (SENSITIVE_QUERY_PARAM.test(key) || SECRET_VALUE_PATTERN.test(value)) {
        parsed.searchParams.set(key, "REDACTED");
      }
    }
    return parsed.toString();
  } catch {
    return redactLogText(trimmed);
  }
}
