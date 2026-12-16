import type { Collector, CollectorInput, CollectorOutput, IssueType } from "@nightlamp/shared";
import { createNotCheckedOutput } from "./index.js";

export interface LogPatternMatch {
  issueType: IssueType;
  matchCount: number;
  lineNumbers: number[];
  samples: string[];
}

interface LogPatternSpec {
  issueType: IssueType;
  regex: RegExp;
}

const LOG_PATTERNS: LogPatternSpec[] = [
  {
    issueType: "BROKEN_WEBHOOK",
    regex:
      /\bwebhook\b.*\b(invalid|failed|error|rejected|unauthorized|signature|secret|401|403|400)\b|constructEvent|\bno signatures found matching\b/i,
  },
  {
    issueType: "EXPIRED_TOKEN",
    regex:
      /\b(jwt|token|oauth|refresh[_\s-]?token|api[_\s-]?key|session)\b.*\b(expired|invalid_grant|revoked|unauthorized)\b|\bTokenExpiredError\b|\b401\s+Unauthorized\b/i,
  },
  {
    issueType: "RATE_LIMIT_FAILURE",
    regex:
      /\b(429|too many requests|rate[_\s-]?limit(?:ed| exceeded)?|quota exceeded|insufficient_quota|throttl(?:ed|ing))\b/i,
  },
  {
    issueType: "SCHEMA_DRIFT",
    regex:
      /\b(column\b.*\b(not found|does not exist)|relation\b.*\bdoes not exist|schema mismatch|unknown column|P2022|SQLSTATE\[42703\])\b/i,
  },
  {
    issueType: "SILENT_API_FAILURE",
    regex:
      /\b(200\b.*\b(error|empty|failed)|empty response|silent(?:ly)? fail(?:ed|ing)?|returned 200 with error)\b/i,
  },
  {
    issueType: "DEPRECATED_DEPENDENCY",
    regex: /\b(deprecated|DeprecationWarning|end of support|sunset(?:ting)?|upgrade to v\d)\b/i,
  },
];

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

const MAX_LOG_CHARS = 20_000;
const MAX_SAMPLES_PER_PATTERN = 3;

export class LogCollector implements Collector {
  readonly name = "logs" as const;

  async collect(input: CollectorInput): Promise<CollectorOutput> {
    if (!input.logs || !input.logs.trim()) {
      return createNotCheckedOutput("logs", "No error logs provided.");
    }

    const bounded = input.logs.slice(0, MAX_LOG_CHARS);
    const redacted = redactLogText(bounded);
    const lines = redacted.split(/\r?\n/);

    const matchesMap = new Map<IssueType, LogPatternMatch>();

    lines.forEach((line, idx) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      for (const spec of LOG_PATTERNS) {
        if (spec.regex.test(trimmed)) {
          const existing = matchesMap.get(spec.issueType) ?? {
            issueType: spec.issueType,
            matchCount: 0,
            lineNumbers: [],
            samples: [],
          };
          existing.matchCount += 1;
          existing.lineNumbers.push(idx + 1);
          if (existing.samples.length < MAX_SAMPLES_PER_PATTERN) {
            existing.samples.push(trimmed.slice(0, 240));
          }
          matchesMap.set(spec.issueType, existing);
        }
      }
    });

    const matches = Array.from(matchesMap.values());
    const totalMatches = matches.reduce((sum, m) => sum + m.matchCount, 0);

    const summary =
      matches.length > 0
        ? `Scanned ${lines.length} redacted log line(s); matched ${totalMatches} known failure signal(s) across ${matches.length} pattern(s).`
        : `Scanned ${lines.length} redacted log line(s); no known failure patterns matched.`;

    return {
      collector: "logs",
      status: "checked",
      summary,
      data: {
        lineCount: lines.length,
        matches,
        redactedExcerpt: redacted.slice(0, 4000),
      },
    };
  }
}
