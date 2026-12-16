import type { CheckState, CollectorType, IssueType, Severity } from "./schemas.js";

export interface CollectorInput {
  scanId: string;
  url: string | null;
  repoUrl: string | null;
  logs: string;
}

export interface CollectorOutput {
  collector: CollectorType;
  status: CheckState;
  summary: string;
  data: Record<string, unknown>;
}

export interface Collector {
  readonly name: CollectorType;
  collect(input: CollectorInput): Promise<CollectorOutput>;
}

export interface EvidenceRecord {
  id: string;
  collector: CollectorType;
  status: CheckState;
  summary: string;
  data: Record<string, unknown>;
}

export interface DraftFinding {
  evidenceIds: string[];
  ruleId: string;
  issueType: IssueType;
  severity: Severity;
  title: string;
  templateExplanation: string;
  templateRemediation: string[];
}

export interface Rule {
  readonly id: string;
  evaluate(evidence: EvidenceRecord[]): DraftFinding[];
}
