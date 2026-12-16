import { z } from "zod";

export const ScanStatusSchema = z.enum(["queued", "running", "completed", "failed"]);
export type ScanStatus = z.infer<typeof ScanStatusSchema>;

export const SeveritySchema = z.enum(["critical", "warning", "info"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const CheckStateSchema = z.enum(["checked", "not_checked", "error"]);
export type CheckState = z.infer<typeof CheckStateSchema>;

export const OverallStatusSchema = z.enum(["healthy", "warning", "critical", "incomplete"]);
export type OverallStatus = z.infer<typeof OverallStatusSchema>;

export const CollectorTypeSchema = z.enum([
  "dependency",
  "http_tls",
  "logs",
  "repo_config",
]);
export type CollectorType = z.infer<typeof CollectorTypeSchema>;

export const IssueTypeSchema = z.enum([
  "DEPRECATED_DEPENDENCY",
  "HTTP_ENDPOINT_FAILURE",
  "TLS_EXPIRY_OR_ERROR",
  "EXPIRED_TOKEN",
  "BROKEN_WEBHOOK",
  "SCHEMA_DRIFT",
  "RATE_LIMIT_FAILURE",
  "SILENT_API_FAILURE",
  "REPO_CONFIG_ISSUE",
]);
export type IssueType = z.infer<typeof IssueTypeSchema>;

export const ProjectSchema = z.object({
  id: z.string().uuid(),
  name: z.string().min(1).max(200),
  url: z.string().url().nullable(),
  repoUrl: z.string().url().nullable(),
  createdAt: z.string().datetime(),
});
export type Project = z.infer<typeof ProjectSchema>;

export const CreateScanInputSchema = z
  .object({
    url: z.string().trim().max(2048).optional().default(""),
    repoUrl: z.string().trim().max(500).optional().default(""),
    logs: z.string().max(20000).optional().default(""),
  })
  .refine(
    (data) => Boolean(data.url || data.repoUrl || data.logs.trim()),
    { message: "Provide at least one input: url, repoUrl, or logs." }
  );
export type CreateScanInput = z.infer<typeof CreateScanInputSchema>;

export const EvidenceSchema = z.object({
  id: z.string().uuid(),
  scanId: z.string().uuid(),
  collector: CollectorTypeSchema,
  status: CheckStateSchema,
  summary: z.string().min(1),
  data: z.record(z.string(), z.unknown()),
  createdAt: z.string().datetime(),
});
export type Evidence = z.infer<typeof EvidenceSchema>;

export const FindingSchema = z.object({
  id: z.string().uuid(),
  scanId: z.string().uuid(),
  // Rule 1: every finding must link to at least one evidence row.
  evidenceIds: z.array(z.string().uuid()).min(1),
  ruleId: z.string().min(1),
  issueType: IssueTypeSchema,
  severity: SeveritySchema,
  title: z.string().min(1).max(200),
  explanation: z.string().min(1),
  remediation: z.array(z.string().min(1)).min(1),
  aiGenerated: z.boolean(),
  createdAt: z.string().datetime(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const ScanSchema = z.object({
  id: z.string().uuid(),
  projectId: z.string().uuid().nullable(),
  status: ScanStatusSchema,
  overallStatus: OverallStatusSchema.nullable(),
  url: z.string().url().nullable(),
  repoUrl: z.string().url().nullable(),
  aiAvailable: z.boolean(),
  error: z.string().nullable(),
  createdAt: z.string().datetime(),
  startedAt: z.string().datetime().nullable(),
  completedAt: z.string().datetime().nullable(),
});
export type Scan = z.infer<typeof ScanSchema>;

export const ScanProgressEventSchema = z.object({
  scanId: z.string().uuid(),
  status: ScanStatusSchema,
  stage: z.string().min(1),
  message: z.string().min(1),
  timestamp: z.string().datetime(),
});
export type ScanProgressEvent = z.infer<typeof ScanProgressEventSchema>;

export const ScanReportSchema = z.object({
  scan: ScanSchema,
  evidence: z.array(EvidenceSchema),
  findings: z.array(FindingSchema),
});
export type ScanReport = z.infer<typeof ScanReportSchema>;
