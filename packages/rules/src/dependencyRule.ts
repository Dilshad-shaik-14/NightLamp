import type { DraftFinding, EvidenceRecord, Rule, Severity } from "@nightlamp/shared";

interface VulnerabilityItem {
  packageName: string;
  installedVersion: string;
  id: string;
  aliases?: string[];
  severity: string;
  summary: string;
  fixedVersion?: string | null;
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  warning: 1,
  critical: 2,
};

export function mapOsvSeverity(rawSeverity: string): Severity {
  const upper = rawSeverity.trim().toUpperCase();
  if (upper === "CRITICAL" || upper === "HIGH") return "critical";
  if (upper === "MODERATE" || upper === "MEDIUM") return "warning";
  return "info";
}

function highestSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

/**
 * Turns checked OSV dependency evidence into deterministic DEPRECATED_DEPENDENCY findings
 * with template explanations and upgrade steps (no AI required).
 */
export class DependencyVulnerabilityRule implements Rule {
  readonly id = "osv-vulnerable-dependency";

  evaluate(evidence: EvidenceRecord[]): DraftFinding[] {
    const depEvidence = evidence.find((e) => e.collector === "dependency");
    if (!depEvidence || depEvidence.status !== "checked") {
      return [];
    }

    const findings: DraftFinding[] = [];
    const vulns = Array.isArray(depEvidence.data.vulnerabilities)
      ? (depEvidence.data.vulnerabilities as VulnerabilityItem[])
      : [];

    const grouped = new Map<string, VulnerabilityItem[]>();
    for (const v of vulns) {
      if (!v || !v.packageName || !v.installedVersion) continue;
      const key = `${v.packageName}@${v.installedVersion}`;
      const list = grouped.get(key) ?? [];
      list.push(v);
      grouped.set(key, list);
    }

    for (const [pkgKey, items] of grouped.entries()) {
      const first = items[0];
      let severity: Severity = "info";
      const ids: string[] = [];
      const fixedVersions = new Set<string>();

      for (const item of items) {
        severity = highestSeverity(severity, mapOsvSeverity(item.severity || "UNKNOWN"));
        const cve = item.aliases?.find((a) => a.startsWith("CVE-"));
        ids.push(cve ? `${item.id} (${cve})` : item.id);
        if (item.fixedVersion) fixedVersions.add(item.fixedVersion);
      }

      const fixes = Array.from(fixedVersions);
      const remediation =
        fixes.length > 0
          ? [
              `Upgrade ${first.packageName} to a patched version (e.g. ${fixes.join(" or ")}).`,
              `Run: npm install ${first.packageName}@${fixes[fixes.length - 1]}`,
              "Re-run your test suite and commit the updated package-lock.json.",
            ]
          : [
              `Review the OSV advisories (${ids.join(", ")}) for ${pkgKey}.`,
              `Check for a newer non-vulnerable release of ${first.packageName} or replace the dependency.`,
            ];

      findings.push({
        evidenceIds: [depEvidence.id],
        ruleId: this.id,
        issueType: "DEPRECATED_DEPENDENCY",
        severity,
        title: `Vulnerable package: ${pkgKey} (${items.length} ${items.length === 1 ? "advisory" : "advisories"})`,
        templateExplanation: `${pkgKey} matched ${items.length} known OSV ${items.length === 1 ? "advisory" : "advisories"} (${ids.join(", ")}): ${first.summary}`,
        templateRemediation: remediation,
      });
    }

    if (depEvidence.data.source === "package.json") {
      findings.push({
        evidenceIds: [depEvidence.id],
        ruleId: "missing-lockfile",
        issueType: "DEPRECATED_DEPENDENCY",
        severity: "info",
        title: "No package-lock.json found; transitive dependencies were not checked",
        templateExplanation:
          "Only direct dependencies in package.json could be checked because no package-lock.json exists at the repository root.",
        templateRemediation: [
          "Run npm install locally to generate package-lock.json and commit it so transitive dependencies can be audited.",
        ],
      });
    }

    return findings;
  }
}
