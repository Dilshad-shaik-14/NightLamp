import type { DraftFinding, EvidenceRecord, IssueType, Rule, Severity } from "@nightlamp/shared";

interface LogMatchEntry {
  issueType: IssueType;
  matchCount: number;
  lineNumbers: number[];
  samples: string[];
}

const LOG_RULE_META: Record<
  IssueType,
  { severity: Severity; title: string; remediation: string[] }
> = {
  BROKEN_WEBHOOK: {
    severity: "critical",
    title: "Webhook verification or delivery errors in logs",
    remediation: [
      "Verify the webhook signing secret in your deployment environment matches the provider dashboard.",
      "Ensure the webhook route reads the raw request body before JSON parsing when verifying signatures.",
    ],
  },
  EXPIRED_TOKEN: {
    severity: "critical",
    title: "Expired or rejected authentication token in logs",
    remediation: [
      "Rotate or refresh the expired OAuth token / API key in your environment variables.",
      "Add automatic token refresh or expiration monitoring before tokens expire.",
    ],
  },
  SCHEMA_DRIFT: {
    severity: "critical",
    title: "Database schema drift errors in logs",
    remediation: [
      "Run pending database migrations against your production database.",
      "Regenerate ORM client types (e.g. Prisma/Drizzle) so queries match the current schema.",
    ],
  },
  RATE_LIMIT_FAILURE: {
    severity: "warning",
    title: "API rate limit or quota exhaustion in logs",
    remediation: [
      "Add exponential backoff retries and response caching for the rate-limited upstream API.",
      "Check your API plan quota and billing alerts.",
    ],
  },
  SILENT_API_FAILURE: {
    severity: "warning",
    title: "Silent API failures (HTTP 200 with empty/error body) in logs",
    remediation: [
      "Validate upstream JSON response bodies explicitly instead of trusting HTTP 200 status alone.",
    ],
  },
  DEPRECATED_DEPENDENCY: {
    severity: "warning",
    title: "Deprecation or end-of-support warning in logs",
    remediation: [
      "Upgrade the flagged package or API endpoint version before support is removed.",
    ],
  },
  HTTP_ENDPOINT_FAILURE: {
    severity: "critical",
    title: "HTTP failure signal in logs",
    remediation: ["Inspect upstream HTTP error logs and service health."],
  },
  TLS_EXPIRY_OR_ERROR: {
    severity: "critical",
    title: "TLS error signal in logs",
    remediation: ["Verify TLS certificate validity and trust chain."],
  },
  REPO_CONFIG_ISSUE: {
    severity: "warning",
    title: "Configuration issue signal in logs",
    remediation: ["Review application configuration and environment variables."],
  },
};

export class LogPatternRule implements Rule {
  readonly id = "log-pattern-match";

  evaluate(evidence: EvidenceRecord[]): DraftFinding[] {
    const logEvidence = evidence.find((e) => e.collector === "logs");
    if (!logEvidence || logEvidence.status !== "checked") {
      return [];
    }

    const matches = Array.isArray(logEvidence.data.matches)
      ? (logEvidence.data.matches as LogMatchEntry[])
      : [];

    return matches.map((match) => {
      const meta = LOG_RULE_META[match.issueType];
      const lineList = match.lineNumbers.slice(0, 5).join(", ");
      const sampleText = match.samples[0] ? ` Sample: "${match.samples[0]}"` : "";

      return {
        evidenceIds: [logEvidence.id],
        ruleId: `${this.id}:${match.issueType.toLowerCase()}`,
        issueType: match.issueType,
        severity: meta.severity,
        title: `${meta.title} (${match.matchCount} match${match.matchCount === 1 ? "" : "es"})`,
        templateExplanation: `Detected ${match.matchCount} ${match.issueType} signal(s) on log line(s) ${lineList}.${sampleText}`,
        templateRemediation: meta.remediation,
      };
    });
  }
}
