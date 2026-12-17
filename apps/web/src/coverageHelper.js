/**
 * Derive clear pass/fail/not-checked status for each collector evidence card.
 */
export function getCheckCoverageOutcome(evidence, findings = []) {
  if (evidence.status === "not_checked") {
    return { label: "NOT CHECKED", color: "var(--text-secondary)", count: 0 };
  }
  if (evidence.status === "error") {
    return { label: "ERROR", color: "var(--status-critical)", count: 0 };
  }

  const linked = findings.filter((f) => (f.evidenceIds || []).includes(evidence.id));
  if (linked.some((f) => f.severity === "critical")) {
    return {
      label: `FAILED (${linked.length})`,
      color: "var(--status-critical)",
      count: linked.length,
    };
  }
  if (linked.length > 0) {
    return {
      label: `WARNING (${linked.length})`,
      color: "var(--status-warning)",
      count: linked.length,
    };
  }
  return { label: "PASSED", color: "var(--status-healthy)", count: 0 };
}

/**
 * Provide actionable next-step guidance for API and network scan errors.
 */
export function getErrorActionHint(errorMessage = "") {
  const lower = String(errorMessage).toLowerCase();
  if (lower.includes("too many requests") || lower.includes("429")) {
    return "Rate limit reached for this IP window. Wait a few minutes or open a sample report below.";
  }
  if (lower.includes("database") || lower.includes("503") || lower.includes("500")) {
    return "Backend or database is temporarily unavailable. Retry in a moment or inspect the offline sample report.";
  }
  if (lower.includes("url") || lower.includes("provide")) {
    return "Enter at least one valid https:// endpoint, GitHub repo URL, or log snippet.";
  }
  return "Check your input URLs/connectivity and retry, or click VIEW_SAMPLE_REPORT to preview output.";
}

export function buildReportExportFilename(report) {
  const shortId = String(report?.scan?.id || "scan")
    .slice(0, 8)
    .toLowerCase();
  return `nightlamp-report-${shortId}.json`;
}

export function serializeReportJson(report) {
  return JSON.stringify(report, null, 2);
}

const SEVERITY_ORDER = { critical: 0, warning: 1, info: 2 };

export function sortFindingsBySeverity(findings = []) {
  return [...findings].sort(
    (a, b) => (SEVERITY_ORDER[a?.severity] ?? 3) - (SEVERITY_ORDER[b?.severity] ?? 3)
  );
}

export function summarizeReportCounts(report) {
  const findings = report?.findings || [];
  const evidence = report?.evidence || [];

  let critical = 0;
  let warning = 0;
  let info = 0;
  for (const f of findings) {
    if (f.severity === "critical") critical += 1;
    else if (f.severity === "warning") warning += 1;
    else info += 1;
  }

  let passed = 0;
  let issues = 0;
  let notChecked = 0;
  let errors = 0;
  for (const ev of evidence) {
    if (ev.status === "not_checked") notChecked += 1;
    else if (ev.status === "error") errors += 1;
    else {
      const outcome = getCheckCoverageOutcome(ev, findings);
      if (outcome.label === "PASSED") passed += 1;
      else issues += 1;
    }
  }

  return {
    critical,
    warning,
    info,
    totalFindings: findings.length,
    passed,
    issues,
    notChecked,
    errors,
  };
}
