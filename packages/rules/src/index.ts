import type {
  DraftFinding,
  EvidenceRecord,
  OverallStatus,
  Rule,
} from "@nightlamp/shared";
import { DependencyVulnerabilityRule } from "./dependencyRule.js";
import { HttpTlsRule } from "./httpTlsRule.js";
import { LogPatternRule } from "./logsRule.js";
import { RepoConfigRule } from "./repoConfigRule.js";

export * from "./dependencyRule.js";
export * from "./httpTlsRule.js";
export * from "./logsRule.js";
export * from "./repoConfigRule.js";

export interface RulesEvaluation {
  overallStatus: OverallStatus;
  findings: DraftFinding[];
}

/**
 * Deterministic rules engine: evaluates registered rules against collected evidence
 * and computes overallStatus without relying on AI.
 */
export class RulesEngine {
  private readonly rules: Rule[] = [];

  register(rule: Rule): this {
    this.rules.push(rule);
    return this;
  }

  evaluate(evidence: EvidenceRecord[]): RulesEvaluation {
    const findings: DraftFinding[] = [];
    for (const rule of this.rules) {
      findings.push(...rule.evaluate(evidence));
    }

    const overallStatus = computeOverallStatus(findings, evidence);
    return { overallStatus, findings };
  }
}

export function computeOverallStatus(
  findings: DraftFinding[],
  evidence: EvidenceRecord[]
): OverallStatus {
  if (findings.some((f) => f.severity === "critical")) return "critical";
  if (findings.some((f) => f.severity === "warning")) return "warning";

  // Rule 2: never report "healthy" if any check was skipped or errored, or nothing was checked.
  if (
    evidence.length === 0 ||
    evidence.some((e) => e.status === "not_checked" || e.status === "error")
  ) {
    return "incomplete";
  }
  return "healthy";
}

export function createDefaultRulesEngine(): RulesEngine {
  return new RulesEngine()
    .register(new DependencyVulnerabilityRule())
    .register(new HttpTlsRule())
    .register(new LogPatternRule())
    .register(new RepoConfigRule());
}
