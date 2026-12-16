import type { DraftFinding, EvidenceRecord, Rule } from "@nightlamp/shared";

interface TlsData {
  checked?: boolean;
  validTo?: string | null;
  daysRemaining?: number | null;
}

const TLS_WARNING_DAYS = 30;

/**
 * Evaluates HTTP availability, status codes, and real TLS certificate expiry dates.
 */
export class HttpTlsRule implements Rule {
  readonly id = "http-tls-health";

  evaluate(evidence: EvidenceRecord[]): DraftFinding[] {
    const httpEvidence = evidence.find((e) => e.collector === "http_tls");
    if (!httpEvidence || httpEvidence.status !== "checked") {
      return [];
    }

    const findings: DraftFinding[] = [];
    const data = httpEvidence.data;
    const url = typeof data.url === "string" ? data.url : "target URL";

    if (data.reachable === false) {
      const errorMessage =
        typeof data.errorMessage === "string" ? data.errorMessage : "Endpoint unreachable";
      const isTls = data.tlsError === true;

      findings.push({
        evidenceIds: [httpEvidence.id],
        ruleId: isTls ? "tls-handshake-error" : "http-unreachable",
        issueType: isTls ? "TLS_EXPIRY_OR_ERROR" : "HTTP_ENDPOINT_FAILURE",
        severity: "critical",
        title: isTls ? `TLS failure on ${url}` : `Target endpoint unreachable (${url})`,
        templateExplanation: `Connecting to ${url} failed: ${errorMessage}`,
        templateRemediation: isTls
          ? [
              "Verify the server's TLS certificate chain is valid and matches the domain name.",
              "Renew or re-issue the certificate if expired.",
            ]
          : [
              "Confirm the service is running and reachable from the public internet.",
              "Check DNS records, firewall rules, and reverse proxy health.",
            ],
      });
      return findings;
    }

    const statusCode = typeof data.statusCode === "number" ? data.statusCode : 0;
    if (statusCode >= 500) {
      findings.push({
        evidenceIds: [httpEvidence.id],
        ruleId: "http-5xx-error",
        issueType: "HTTP_ENDPOINT_FAILURE",
        severity: "critical",
        title: `Endpoint returned HTTP ${statusCode}`,
        templateExplanation: `${url} responded with server error HTTP ${statusCode}.`,
        templateRemediation: [
          "Inspect server application logs around the failing route.",
          "Check upstream database or third-party API health checks.",
        ],
      });
    } else if (statusCode === 429) {
      findings.push({
        evidenceIds: [httpEvidence.id],
        ruleId: "http-rate-limited",
        issueType: "RATE_LIMIT_FAILURE",
        severity: "warning",
        title: `Endpoint returned HTTP 429 (Rate Limited)`,
        templateExplanation: `${url} responded with HTTP 429 Too Many Requests.`,
        templateRemediation: [
          "Check rate-limit quotas and add backoff/caching on high-traffic endpoints.",
        ],
      });
    } else if (statusCode >= 400) {
      findings.push({
        evidenceIds: [httpEvidence.id],
        ruleId: "http-4xx-error",
        issueType: "HTTP_ENDPOINT_FAILURE",
        severity: "warning",
        title: `Endpoint returned HTTP ${statusCode}`,
        templateExplanation: `${url} responded with client error HTTP ${statusCode}.`,
        templateRemediation: [
          "Verify the URL path, auth requirements, and routing configuration.",
        ],
      });
    }

    const tls = data.tls as TlsData | undefined;
    if (tls?.checked && typeof tls.daysRemaining === "number") {
      if (tls.daysRemaining <= 0) {
        findings.push({
          evidenceIds: [httpEvidence.id],
          ruleId: "tls-expired",
          issueType: "TLS_EXPIRY_OR_ERROR",
          severity: "critical",
          title: `TLS certificate expired (${tls.validTo})`,
          templateExplanation: `The TLS certificate for ${url} expired on ${tls.validTo}.`,
          templateRemediation: [
            "Renew and deploy a valid TLS certificate immediately.",
            "Enable automatic certificate renewal (e.g. ACME / Let's Encrypt).",
          ],
        });
      } else if (tls.daysRemaining <= TLS_WARNING_DAYS) {
        findings.push({
          evidenceIds: [httpEvidence.id],
          ruleId: "tls-expiring-soon",
          issueType: "TLS_EXPIRY_OR_ERROR",
          severity: "warning",
          title: `TLS certificate expires in ${tls.daysRemaining} days`,
          templateExplanation: `The TLS certificate for ${url} expires on ${tls.validTo} (${tls.daysRemaining} days remaining).`,
          templateRemediation: [
            "Renew the TLS certificate before it expires to avoid outage.",
            "Verify auto-renewal is configured and not blocked by DNS/HTTP challenges.",
          ],
        });
      }
    }

    return findings;
  }
}
