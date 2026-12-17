import { lazy, Suspense, useState, useEffect, useReducer, useRef } from "react";
import "./index.css";
import {
  buildReportExportFilename,
  getCheckCoverageOutcome,
  getErrorActionHint,
  serializeReportJson,
  sortFindingsBySeverity,
  summarizeReportCounts,
} from "./coverageHelper";
import { SAMPLE_SCAN_REPORT } from "./sampleReport";
import { initialScanState, scanReducer } from "./scanState";
import {
  fetchScanReport,
  fetchV2Health,
  loadLocalRecentScans,
  saveLocalRecentScan,
  startV2Scan,
  waitForScanCompletion,
} from "./v2Api";

const LineWaves = lazy(() => import("./LineWaves"));
const Shuffle = lazy(() => import("./Shuffle"));

const SEVERITY_MAP = {
  critical: { color: "var(--status-critical)", label: "CRITICAL" },
  warning: { color: "var(--status-warning)", label: "WARNING" },
  info: { color: "var(--accent-nightlamp)", label: "INFO" },
};

const CHECK_STATE_MAP = {
  checked: { color: "var(--status-healthy)", label: "CHECKED" },
  not_checked: { color: "var(--text-secondary)", label: "NOT CHECKED" },
  error: { color: "var(--status-critical)", label: "ERROR" },
};

const OVERALL_STATUS_MAP = {
  critical: { color: "var(--status-critical)", badge: "!!!", label: "ACTIVE_FAILURE" },
  warning: { color: "var(--status-warning)", badge: "!", label: "WARNING_DETECTED" },
  incomplete: { color: "var(--status-warning)", badge: "?", label: "INCOMPLETE_CHECKS" },
  healthy: { color: "var(--status-healthy)", badge: "OK", label: "CONFIRMED_HEALTHY" },
};

function LandingPage({ onStart }) {
  return (
    <div
      style={{
        height: "100vh",
        width: "100vw",
        position: "relative",
        overflow: "hidden",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "#000",
      }}
    >
      <Suspense fallback={null}>
        <LineWaves
          speed={0.3}
          innerLineCount={32}
          outerLineCount={36}
          warpIntensity={1}
          rotation={-45}
          edgeFadeWidth={0}
          colorCycleSpeed={1}
          brightness={0.2}
          color1="#ffffff"
          color2="#ffffff"
          color3="#ffffff"
          enableMouseInteraction
          mouseInfluence={2}
        />
      </Suspense>

      <div
        className="animate-fade-in"
        style={{
          position: "relative",
          zIndex: 1,
          textAlign: "center",
          padding: "var(--space-xl)",
          maxWidth: "1200px",
          width: "100%",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
        }}
      >
        <div style={{ position: "relative", padding: "var(--space-xl)" }}>
          <div style={{ marginBottom: "var(--space-md)", width: "100%", overflow: "hidden" }}>
            <Suspense
              fallback={
                <div
                  style={{
                    fontFamily: "'Jersey 25', sans-serif",
                    fontSize: "clamp(60px, 15vw, 180px)",
                    letterSpacing: "0.05em",
                    lineHeight: 0.9,
                    color: "var(--accent-nightlamp)",
                  }}
                >
                  NIGHTLAMP
                </div>
              }
            >
              <Shuffle
                text="NIGHTLAMP"
                shuffleDirection="right"
                duration={1.2}
                animationMode="evenodd"
                shuffleTimes={4}
                ease="steps(4)"
                stagger={0.08}
                textAlign="center"
                className="brand-shuffle"
                colorFrom="var(--accent-nightlamp)"
                colorTo="var(--accent-nightlamp)"
                style={{
                  fontFamily: "'Jersey 25', sans-serif",
                  fontSize: "clamp(60px, 15vw, 180px)",
                  letterSpacing: "0.05em",
                  fontWeight: 400,
                  lineHeight: 0.9,
                  whiteSpace: "nowrap",
                }}
              />
            </Suspense>
          </div>

          <div
            style={{
              fontFamily: "var(--font-terminal)",
              fontSize: "20px",
              color: "#fff",
              margin: "0 0 var(--space-xl)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "16px",
              letterSpacing: "6px",
              textTransform: "uppercase",
              textShadow: "0 0 10px rgba(255,255,255,0.2)",
            }}
          >
            <span style={{ color: "var(--accent-nightlamp)" }}>--</span>
            <span className="cursor-blink">EVIDENCE-BACKED APP DIAGNOSTICS</span>
            <span style={{ color: "var(--accent-nightlamp)" }}>--</span>
          </div>

          <button type="button" onClick={onStart} className="premium-button">
            INITIATE_DIAGNOSTICS
          </button>
        </div>
      </div>
    </div>
  );
}

function TerminalLoading({ message }) {
  return (
    <div
      className="animate-fade-in"
      style={{
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        minHeight: "100vh",
        background: "var(--bg-primary)",
        position: "relative",
        overflow: "hidden",
      }}
    >
      <div
        style={{
          position: "absolute",
          top: 0,
          left: 0,
          right: 0,
          height: "2px",
          background: "var(--accent-nightlamp)",
          boxShadow: "0 0 20px var(--accent-nightlamp)",
          animation: "scanner-line 3s linear infinite",
          opacity: 0.3,
          zIndex: 10,
        }}
      />

      <div
        className="glass-panel"
        style={{
          padding: "var(--space-xl)",
          borderRadius: "var(--radius-lg)",
          textAlign: "center",
          maxWidth: "560px",
          width: "90%",
          boxShadow: "0 20px 50px rgba(0,0,0,0.5), 0 0 20px var(--accent-nightlamp-dim)",
        }}
      >
        <div
          style={{
            fontFamily: "var(--font-display)",
            fontSize: "10px",
            textTransform: "uppercase",
            letterSpacing: "4px",
            marginBottom: "var(--space-lg)",
            color: "var(--accent-nightlamp)",
            opacity: 0.8,
          }}
        >
          Nightlamp Live Scan Pipeline
        </div>

        <div
          className="cursor-blink"
          style={{
            fontFamily: "var(--font-display)",
            fontSize: "18px",
            color: "var(--text-primary)",
            letterSpacing: "1px",
            marginBottom: "var(--space-xl)",
          }}
        >
          {message}
        </div>

        <div style={{ display: "flex", justifyContent: "center", gap: "var(--space-sm)" }}>
          {[...Array(8)].map((_, i) => (
            <div
              key={i}
              style={{
                width: "20px",
                height: "6px",
                background: "var(--accent-nightlamp)",
                borderRadius: "2px",
                opacity: 0.2,
                animation: `blink 0.8s ${i * 0.1}s infinite alternate`,
              }}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

function ErrorState({ error, onRetry }) {
  return (
    <div
      role="alert"
      className="glass-panel"
      style={{
        color: "var(--status-critical)",
        borderRadius: "var(--radius-md)",
        marginBottom: "var(--space-md)",
        background: "var(--status-critical-bg)",
        padding: "var(--space-md)",
      }}
    >
      <div style={{ fontWeight: "bold", fontFamily: "var(--font-display)", fontSize: "12px" }}>
        SYSTEM_ERROR
      </div>
      <div style={{ fontSize: "13px", marginTop: "4px" }}>{error}</div>
      <div style={{ fontSize: "12px", color: "var(--text-secondary)", fontFamily: "var(--font-mono)", marginTop: "6px" }}>
        {getErrorActionHint(error)}
      </div>
      <button
        type="button"
        onClick={onRetry}
        style={{
          background: "transparent",
          color: "var(--status-critical)",
          border: "1px solid var(--status-critical)",
          marginTop: "10px",
          padding: "4px 8px",
          cursor: "pointer",
        }}
      >
        RETRY
      </button>
    </div>
  );
}

function FindingCard({ finding, evidenceById, index }) {
  const [expanded, setExpanded] = useState(finding.severity !== "info");
  const [copied, setCopied] = useState(false);
  const meta = SEVERITY_MAP[finding.severity] || SEVERITY_MAP.info;
  const linkedEvidence = (finding.evidenceIds || [])
    .map((id) => evidenceById.get(id))
    .filter(Boolean);

  const copyFix = (e) => {
    e.stopPropagation();
    navigator.clipboard.writeText((finding.remediation || []).join("\n"));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div
      className="animate-slide-up"
      style={{
        animationDelay: `${index * 0.08}s`,
        marginBottom: "var(--space-md)",
        background: "rgba(255,255,255,0.02)",
        boxShadow: "4px 4px 0px #000, -1px -1px 0px rgba(255,255,255,0.1)",
        overflow: "hidden",
        borderLeft: `4px solid ${meta.color}`,
      }}
    >
      <button
        type="button"
        onClick={() => setExpanded(!expanded)}
        aria-expanded={expanded}
        style={{
          width: "100%",
          background: "transparent",
          textAlign: "left",
          padding: "var(--space-lg)",
          cursor: "pointer",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "var(--space-lg)" }}>
          <span
            style={{
              fontFamily: "var(--font-terminal)",
              fontSize: "14px",
              color: meta.color,
              border: `1px solid ${meta.color}`,
              padding: "2px 8px",
              textTransform: "uppercase",
            }}
          >
            {meta.label}
          </span>
          <span style={{ fontFamily: "'Jersey 10', sans-serif", fontSize: "24px", color: "var(--text-primary)" }}>
            {finding.title}
          </span>
        </div>
        <span style={{ color: "var(--text-secondary)", fontSize: "12px", fontFamily: "var(--font-terminal)" }}>
          {expanded ? "[ COLLAPSE ]" : "[ EXPAND ]"}
        </span>
      </button>

      {expanded && (
        <div style={{ padding: "0 var(--space-lg) var(--space-lg)", animation: "fade-in 0.3s ease" }}>
          <div style={{ height: "1px", background: "rgba(255,255,255,0.05)", marginBottom: "var(--space-lg)" }} />

          <div style={{ marginBottom: "var(--space-lg)" }}>
            <div style={{ fontFamily: "var(--font-mono)", fontSize: "11px", color: "var(--accent-nightlamp)", marginBottom: "6px" }}>
              {finding.issueType} // RULE: {finding.ruleId}
            </div>
            <p style={{ color: "var(--text-primary)", fontSize: "15px", fontFamily: "var(--font-mono)", lineHeight: 1.6, margin: 0, opacity: 0.9 }}>
              {finding.explanation}
            </p>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: "var(--space-xl)" }}>
            <div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "var(--space-md)" }}>
                <div style={{ fontFamily: "var(--font-mono)", fontSize: "11px", color: "var(--text-secondary)", textTransform: "uppercase", letterSpacing: "2px" }}>
                  RESOLUTION_PROTOCOL
                </div>
                <button
                  type="button"
                  onClick={copyFix}
                  style={{
                    background: "transparent",
                    border: `1px solid ${copied ? "var(--status-healthy)" : "rgba(255,255,255,0.2)"}`,
                    color: copied ? "var(--status-healthy)" : "var(--text-secondary)",
                    fontSize: "10px",
                    fontFamily: "var(--font-terminal)",
                    padding: "2px 8px",
                    cursor: "pointer",
                  }}
                >
                  {copied ? "COPIED" : "[ COPY ]"}
                </button>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                {(finding.remediation || []).map((step, i) => (
                  <div
                    key={i}
                    style={{
                      display: "flex",
                      gap: "var(--space-md)",
                      fontSize: "14px",
                      color: "var(--text-primary)",
                      fontFamily: "var(--font-mono)",
                      background: "rgba(255,255,255,0.03)",
                      padding: "10px",
                      borderLeft: "2px solid rgba(255,255,255,0.1)",
                    }}
                  >
                    <span style={{ color: "var(--accent-nightlamp)", opacity: 0.7 }}>{`${i + 1}.`}</span>
                    <span style={{ lineHeight: 1.5 }}>{step}</span>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div style={{ fontFamily: "var(--font-mono)", fontSize: "11px", color: "var(--text-secondary)", marginBottom: "var(--space-md)", textTransform: "uppercase", letterSpacing: "2px" }}>
                EVIDENCE_LINKED ({linkedEvidence.length})
              </div>
              {linkedEvidence.map((ev) => (
                <div
                  key={ev.id}
                  style={{
                    background: "#000",
                    border: "1px solid rgba(255,255,255,0.08)",
                    padding: "var(--space-md)",
                    fontFamily: "var(--font-mono)",
                    fontSize: "12px",
                    color: "var(--text-secondary)",
                  }}
                >
                  <div style={{ color: "var(--accent-nightlamp)", marginBottom: "4px" }}>
                    [{ev.collector.toUpperCase()}] {ev.status.toUpperCase()}
                  </div>
                  <div>{ev.summary}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

const PRINT_COLOR_MAP = {
  critical: "#b91c1c",
  warning: "#b45309",
  info: "#1d4ed8",
  passed: "#047857",
  neutral: "#4b5563",
};

function PrintableReport({ report, evidenceById }) {
  const overall = OVERALL_STATUS_MAP[report.scan.overallStatus] || OVERALL_STATUS_MAP.incomplete;
  const evidenceList = report.evidence || [];
  const sortedFindings = sortFindingsBySeverity(report.findings || []);
  const counts = summarizeReportCounts(report);
  const completedText = report.scan.completedAt || report.scan.createdAt || "";

  return (
    <div className="print-report" aria-hidden="true">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          borderBottom: "2px solid #111827",
          paddingBottom: "12px",
          marginBottom: "14px",
        }}
      >
        <div>
          <div style={{ fontSize: "9pt", fontWeight: 700, letterSpacing: "0.1em", color: "#4b5563" }}>
            NIGHTLAMP V2 // DIAGNOSTIC REPORT
          </div>
          <h1 style={{ margin: "4px 0 4px", fontSize: "18pt", color: "#111827", wordBreak: "break-word" }}>
            {report.scan.repoUrl || report.scan.url || "Log Diagnostic"}
          </h1>
          <div style={{ fontSize: "9pt", color: "#4b5563" }}>
            Scan ID: {report.scan.id} | Generated: {completedText} | AI Explainer:{" "}
            {report.scan.aiAvailable ? "ONLINE" : "OFFLINE (Deterministic)"}
          </div>
          {(report.scan.url || report.scan.repoUrl) && (
            <div style={{ fontSize: "9pt", color: "#4b5563", marginTop: "2px" }}>
              {report.scan.url ? `Live URL: ${report.scan.url}` : ""}
              {report.scan.url && report.scan.repoUrl ? " | " : ""}
              {report.scan.repoUrl ? `Repo: ${report.scan.repoUrl}` : ""}
            </div>
          )}
        </div>
        <div
          style={{
            border: "2px solid #111827",
            padding: "6px 10px",
            fontWeight: 700,
            fontSize: "10pt",
            whiteSpace: "nowrap",
          }}
        >
          {overall.label}
        </div>
      </div>

      <div className="print-section-title">Executive Summary</div>
      <table className="print-table">
        <thead>
          <tr>
            <th>Critical Findings</th>
            <th>Warning Findings</th>
            <th>Info Findings</th>
            <th>Total Findings</th>
            <th>Checks Passed</th>
            <th>Checks w/ Issues</th>
            <th>Not Checked / Error</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td style={{ fontWeight: 700, color: counts.critical > 0 ? PRINT_COLOR_MAP.critical : "#111827" }}>
              {counts.critical}
            </td>
            <td style={{ fontWeight: 700, color: counts.warning > 0 ? PRINT_COLOR_MAP.warning : "#111827" }}>
              {counts.warning}
            </td>
            <td style={{ fontWeight: 700, color: PRINT_COLOR_MAP.info }}>{counts.info}</td>
            <td style={{ fontWeight: 700 }}>{counts.totalFindings}</td>
            <td style={{ fontWeight: 700, color: PRINT_COLOR_MAP.passed }}>{counts.passed}</td>
            <td style={{ fontWeight: 700 }}>{counts.issues}</td>
            <td>{counts.notChecked + counts.errors}</td>
          </tr>
        </tbody>
      </table>

      <div className="print-section-title">Check Coverage (All Systems)</div>
      <table className="print-table">
        <thead>
          <tr>
            <th style={{ width: "18%" }}>Check</th>
            <th style={{ width: "18%" }}>Outcome</th>
            <th>Evidence Summary</th>
          </tr>
        </thead>
        <tbody>
          {evidenceList.map((ev) => {
            const outcome =
              ev.status === "checked"
                ? getCheckCoverageOutcome(ev, sortedFindings)
                : CHECK_STATE_MAP[ev.status] || CHECK_STATE_MAP.not_checked;
            const textColor =
              outcome.label === "PASSED"
                ? PRINT_COLOR_MAP.passed
                : outcome.label.startsWith("FAILED") || outcome.label === "ERROR"
                  ? PRINT_COLOR_MAP.critical
                  : outcome.label.startsWith("WARNING")
                    ? PRINT_COLOR_MAP.warning
                    : PRINT_COLOR_MAP.neutral;
            return (
              <tr key={ev.id}>
                <td style={{ fontWeight: 700 }}>{ev.collector.toUpperCase()}</td>
                <td style={{ fontWeight: 700, color: textColor }}>{outcome.label}</td>
                <td>{ev.summary}</td>
              </tr>
            );
          })}
        </tbody>
      </table>

      <div className="print-section-title">Detailed Findings ({sortedFindings.length})</div>
      {sortedFindings.length === 0 ? (
        <div className="print-card">No rule findings triggered for the checked evidence.</div>
      ) : (
        sortedFindings.map((finding, idx) => {
          const sevColor = PRINT_COLOR_MAP[finding.severity] || PRINT_COLOR_MAP.info;
          const linkedEvidence = (finding.evidenceIds || [])
            .map((id) => evidenceById.get(id))
            .filter(Boolean);
          return (
            <div
              key={finding.id}
              className="print-card"
              style={{ borderLeft: `4px solid ${sevColor}` }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", gap: "8px", marginBottom: "6px" }}>
                <div style={{ fontWeight: 700, fontSize: "11.5pt" }}>
                  {idx + 1}. {finding.title}
                </div>
                <span
                  style={{
                    fontSize: "8.5pt",
                    fontWeight: 700,
                    color: sevColor,
                    border: `1px solid ${sevColor}`,
                    padding: "1px 6px",
                    textTransform: "uppercase",
                    whiteSpace: "nowrap",
                    height: "fit-content",
                  }}
                >
                  {finding.severity}
                </span>
              </div>
              <div style={{ fontSize: "8.5pt", color: "#4b5563", marginBottom: "6px", fontFamily: "monospace" }}>
                {finding.issueType} // RULE: {finding.ruleId}
              </div>
              <p style={{ margin: "0 0 8px", color: "#1f2937" }}>{finding.explanation}</p>
              <div style={{ fontWeight: 700, fontSize: "9.5pt", marginBottom: "4px" }}>
                Recommended Remediation:
              </div>
              <ol style={{ margin: "0 0 8px", paddingLeft: "18px" }}>
                {(finding.remediation || []).map((step, stepIdx) => (
                  <li key={stepIdx} style={{ marginBottom: "2px" }}>
                    {step}
                  </li>
                ))}
              </ol>
              {linkedEvidence.length > 0 && (
                <div style={{ fontSize: "9pt", color: "#374151", background: "#f9fafb", padding: "6px 8px", borderRadius: "4px" }}>
                  <strong>Evidence:</strong>{" "}
                  {linkedEvidence
                    .map((ev) => `[${ev.collector.toUpperCase()}] ${ev.summary}`)
                    .join(" | ")}
                </div>
              )}
            </div>
          );
        })
      )}
    </div>
  );
}

function ReportDashboard({ report, onReset }) {
  const overall = OVERALL_STATUS_MAP[report.scan.overallStatus] || OVERALL_STATUS_MAP.incomplete;
  const evidenceList = report.evidence || [];
  const findingsList = sortFindingsBySeverity(report.findings || []);
  const evidenceById = new Map(evidenceList.map((e) => [e.id, e]));

  const downloadJson = () => {
    const blob = new Blob([serializeReportJson(report)], { type: "application/json" });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = buildReportExportFilename(report);
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(objectUrl);
  };

  return (
    <>
      <div className="screen-only animate-fade-in" style={{ maxWidth: "1000px", margin: "0 auto", padding: "var(--space-xl) var(--space-md)" }}>
      <header
        className="report-header"
        style={{
          marginBottom: "var(--space-xl)",
          borderBottom: "1px solid rgba(255,255,255,0.1)",
          paddingBottom: "var(--space-lg)",
        }}
      >
        <div>
          <div style={{ fontFamily: "var(--font-terminal)", color: "var(--accent-nightlamp)", fontSize: "12px", letterSpacing: "2px", marginBottom: "8px" }}>
            {">"} SCAN_RESULTS_LOADED // {report.scan.id.slice(0, 8).toUpperCase()}
          </div>
          <h1 style={{ margin: 0, fontSize: "clamp(28px, 5vw, 40px)", fontFamily: "'Jersey 10', sans-serif", color: "var(--text-primary)", lineHeight: 1, wordBreak: "break-word" }}>
            {report.scan.repoUrl || report.scan.url || "Log Diagnostic"}
          </h1>
        </div>
        <div className="report-actions no-print">
          <button
            type="button"
            onClick={downloadJson}
            style={{
              background: "transparent",
              color: "var(--text-primary)",
              border: "1px solid rgba(255,255,255,0.25)",
              padding: "10px 14px",
              fontSize: "11px",
            }}
          >
            EXPORT_JSON
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            style={{
              background: "transparent",
              color: "var(--text-primary)",
              border: "1px solid rgba(255,255,255,0.25)",
              padding: "10px 14px",
              fontSize: "11px",
            }}
          >
            PRINT / PDF
          </button>
          <button type="button" onClick={onReset} className="premium-button" style={{ padding: "10px 20px", fontSize: "12px" }}>
            NEW_SCAN
          </button>
        </div>
      </header>

      <div
        style={{
          display: "flex",
          gap: "var(--space-xl)",
          marginBottom: "var(--space-xl)",
          background: "rgba(255,255,255,0.02)",
          padding: "var(--space-lg)",
          boxShadow: "4px 4px 0px #000",
        }}
      >
        <div
          style={{
            width: "60px",
            height: "60px",
            border: `2px solid ${overall.color}`,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: "24px",
            color: overall.color,
            fontFamily: "var(--font-terminal)",
          }}
        >
          {overall.badge}
        </div>
        <div style={{ flex: 1 }}>
          <div style={{ fontFamily: "var(--font-mono)", fontSize: "12px", color: overall.color, textTransform: "uppercase", marginBottom: "8px", letterSpacing: "1px" }}>
            SYSTEM_INTEGRITY_STATUS: {overall.label}
          </div>
          <div style={{ fontSize: "14px", color: "var(--text-secondary)", fontFamily: "var(--font-mono)", lineHeight: 1.6 }}>
            Findings: {findingsList.length} | AI Explainer:{" "}
            {report.scan.aiAvailable ? "ONLINE" : "OFFLINE (DETERMINISTIC REPORT)"}
          </div>
        </div>
      </div>

      <div style={{ marginBottom: "var(--space-xl)" }}>
        <div style={{ fontFamily: "var(--font-terminal)", fontSize: "12px", color: "var(--text-secondary)", marginBottom: "var(--space-sm)", textTransform: "uppercase" }}>
          -- CHECK_COVERAGE (UNCHECKED SYSTEMS ARE NEVER REPORTED HEALTHY) --
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "var(--space-md)" }}>
          {evidenceList.map((ev) => {
            const stateMeta =
              ev.status === "checked"
                ? getCheckCoverageOutcome(ev, findingsList)
                : CHECK_STATE_MAP[ev.status] || CHECK_STATE_MAP.not_checked;
            return (
              <div
                key={ev.id}
                style={{
                  background: "rgba(255,255,255,0.02)",
                  border: "1px solid rgba(255,255,255,0.08)",
                  borderLeft: `3px solid ${stateMeta.color}`,
                  padding: "var(--space-md)",
                  fontFamily: "var(--font-mono)",
                  fontSize: "12px",
                }}
              >
                <div style={{ color: stateMeta.color, marginBottom: "4px", fontWeight: "bold" }}>
                  {ev.collector.toUpperCase()} — {stateMeta.label}
                </div>
                <div style={{ color: "var(--text-secondary)", lineHeight: 1.4 }}>{ev.summary}</div>
              </div>
            );
          })}
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-md)" }}>
        <div style={{ fontFamily: "var(--font-terminal)", fontSize: "12px", color: "var(--text-secondary)", marginBottom: "var(--space-sm)", textTransform: "uppercase" }}>
          -- FINDINGS_FEED --
        </div>
        {findingsList.length === 0 ? (
          <div style={{ fontFamily: "var(--font-mono)", fontSize: "14px", color: "var(--text-secondary)", padding: "var(--space-md)", background: "rgba(255,255,255,0.02)" }}>
            No rule findings triggered for the checked evidence.
          </div>
        ) : (
          findingsList.map((finding, i) => (
            <FindingCard key={finding.id} finding={finding} evidenceById={evidenceById} index={i} />
          ))
        )}
      </div>
      </div>
      <PrintableReport report={report} evidenceById={evidenceById} />
    </>
  );
}

export default function App() {
  const [scanState, dispatch] = useReducer(scanReducer, initialScanState);
  const { screen, stageMessage, report, error } = scanState;
  const [url, setUrl] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [logs, setLogs] = useState("");
  const [apiHealthy, setApiHealthy] = useState(null);
  const [recentScans, setRecentScans] = useState(() => loadLocalRecentScans());
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    fetchV2Health().then((ok) => {
      if (mountedRef.current) setApiHealthy(ok);
    });
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const runDiagnostic = async () => {
    if (!url.trim() && !repoUrl.trim() && !logs.trim()) return;
    const scanLabel = repoUrl.trim() || url.trim() || "Log scan";
    let queuedScanId = null;
    dispatch({ type: "SCAN_START" });

    try {
      const queued = await startV2Scan({ url, repoUrl, logs });
      queuedScanId = queued.scanId;
      setRecentScans(
        saveLocalRecentScan({
          id: queued.scanId,
          label: scanLabel,
          status: queued.status,
        })
      );
      dispatch({ type: "SCAN_PROGRESS", message: "SCAN QUEUED FOR WORKER..." });
      await waitForScanCompletion(queued.scanId, (event) => {
        dispatch({ type: "SCAN_PROGRESS", message: event.message.toUpperCase() });
      });
      const fullReport = await fetchScanReport(queued.scanId);
      setRecentScans(
        saveLocalRecentScan({
          id: fullReport.scan.id,
          label: fullReport.scan.repoUrl || fullReport.scan.url || scanLabel,
          status: fullReport.scan.status,
          createdAt: fullReport.scan.createdAt,
        })
      );
      if (fullReport.scan.status === "failed") {
        dispatch({
          type: "SCAN_ERROR",
          error: fullReport.scan.error || "Scan failed.",
        });
        return;
      }
      dispatch({ type: "SCAN_SUCCESS", report: fullReport });
    } catch (err) {
      if (queuedScanId) {
        setRecentScans(
          saveLocalRecentScan({
            id: queuedScanId,
            label: scanLabel,
            status: "failed",
          })
        );
      }
      dispatch({
        type: "SCAN_ERROR",
        error: err instanceof Error ? err.message : "Scan failed.",
      });
    }
  };

  const openSavedScan = async (scanId) => {
    dispatch({ type: "SCAN_START" });
    try {
      let fullReport = await fetchScanReport(scanId);
      if (fullReport.scan.status === "queued" || fullReport.scan.status === "running") {
        dispatch({
          type: "SCAN_PROGRESS",
          message:
            fullReport.scan.status === "running"
              ? "RUNNING DEPENDENCY & DIAGNOSTIC COLLECTORS..."
              : "SCAN QUEUED FOR WORKER...",
        });
        await waitForScanCompletion(scanId, (event) => {
          dispatch({ type: "SCAN_PROGRESS", message: event.message.toUpperCase() });
        });
        fullReport = await fetchScanReport(scanId);
      }
      setRecentScans(
        saveLocalRecentScan({
          id: fullReport.scan.id,
          label: fullReport.scan.repoUrl || fullReport.scan.url || "Log scan",
          status: fullReport.scan.status,
          createdAt: fullReport.scan.createdAt,
        })
      );
      if (fullReport.scan.status === "failed") {
        dispatch({
          type: "SCAN_ERROR",
          error: fullReport.scan.error || "Scan failed before completing.",
        });
        return;
      }
      dispatch({ type: "SCAN_SUCCESS", report: fullReport });
    } catch (err) {
      dispatch({
        type: "SCAN_ERROR",
        error: err instanceof Error ? err.message : "Failed to load scan.",
      });
    }
  };

  const handleStart = () => {
    setUrl("");
    setRepoUrl("");
    setLogs("");
    dispatch({ type: "ENTER_INPUT" });
  };

  return (
    <div className="animate-fade-in">
      {screen === "landing" && <LandingPage onStart={handleStart} />}

      {screen === "input" && (
        <div className="container-full">
          <div className="hero-side">
            <div style={{ marginBottom: "var(--space-md)" }}>
              <Suspense
                fallback={
                  <div style={{ fontFamily: "var(--font-display)", fontSize: "12px", letterSpacing: "4px", fontWeight: "bold", color: "var(--accent-nightlamp)" }}>
                    NIGHTLAMP
                  </div>
                }
              >
                <Shuffle
                  text="NIGHTLAMP"
                  shuffleDirection="right"
                  duration={0.8}
                  animationMode="evenodd"
                  shuffleTimes={4}
                  ease="expo.out"
                  stagger={0.05}
                  textAlign="left"
                  className="is-ready"
                  colorFrom="var(--accent-nightlamp)"
                  colorTo="var(--accent-nightlamp)"
                  style={{
                    fontFamily: "var(--font-display)",
                    fontSize: "12px",
                    letterSpacing: "4px",
                    fontWeight: "bold",
                  }}
                />
              </Suspense>
            </div>
            <div className="animate-slide-up">
              <h1 style={{ fontSize: "7vw", lineHeight: 0.9, margin: "var(--space-lg) 0", fontWeight: 700, letterSpacing: "-0.05em" }}>
                DEBUG<br />
                <span style={{ color: "var(--text-secondary)" }}>YOUR</span><br />
                REALITY.
              </h1>
              <p style={{ fontSize: "20px", color: "var(--text-secondary)", maxWidth: "500px", lineHeight: 1.6 }}>
                Deterministic code checks with evidence-linked findings and live scan progress.
              </p>
            </div>
            <div style={{ display: "flex", gap: "var(--space-xl)", fontFamily: "var(--font-display)", fontSize: "10px", color: "var(--text-secondary)", letterSpacing: "2px" }}>
              <div>
                [ CORE_STATUS: {apiHealthy === null ? "CHECKING" : apiHealthy ? "ONLINE" : "OFFLINE"} ]
              </div>
              <div>[ ENGINE: V2 DETERMINISTIC ]</div>
            </div>
          </div>

          <div className="input-side">
            <div className="glass-panel" style={{ padding: "var(--space-xl)", borderRadius: "var(--radius-lg)" }}>
              <div style={{ fontFamily: "var(--font-display)", fontSize: "10px", color: "var(--accent-nightlamp)", marginBottom: "var(--space-xl)", letterSpacing: "3px", textAlign: "center" }}>
                ESTABLISH_CONNECTION
              </div>
              {error && <ErrorState error={error} onRetry={runDiagnostic} />}
              <div style={{ display: "flex", flexDirection: "column", gap: "var(--space-lg)" }}>
                <div>
                  <label htmlFor="nightlamp-url" style={{ display: "block", fontFamily: "var(--font-display)", fontSize: "10px", color: "var(--text-secondary)", marginBottom: "8px" }}>
                    LIVE_URL
                  </label>
                  <input
                    id="nightlamp-url"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="https://app-endpoint.io"
                  />
                </div>
                <div>
                  <label htmlFor="nightlamp-repo" style={{ display: "block", fontFamily: "var(--font-display)", fontSize: "10px", color: "var(--text-secondary)", marginBottom: "8px" }}>
                    SOURCE_REPO
                  </label>
                  <input
                    id="nightlamp-repo"
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                    placeholder="https://github.com/org/repo"
                  />
                </div>
                <div>
                  <label htmlFor="nightlamp-logs" style={{ display: "block", fontFamily: "var(--font-display)", fontSize: "10px", color: "var(--text-secondary)", marginBottom: "8px" }}>
                    ERROR_DUMP
                  </label>
                  <textarea
                    id="nightlamp-logs"
                    value={logs}
                    onChange={(e) => setLogs(e.target.value)}
                    placeholder="Paste logs..."
                    rows={5}
                  />
                  <div style={{ marginTop: "6px", fontFamily: "var(--font-mono)", fontSize: "11px", color: "var(--text-secondary)", lineHeight: 1.4 }}>
                    Common tokens and keys are redacted before saving, but regexes cannot catch everything — do not paste passwords, API keys, secrets, or personal data.
                  </div>
                </div>
                <button
                  type="button"
                  onClick={runDiagnostic}
                  disabled={!url.trim() && !repoUrl.trim() && !logs.trim()}
                  style={{
                    background: !url.trim() && !repoUrl.trim() && !logs.trim() ? "rgba(255,255,255,0.05)" : "var(--accent-nightlamp)",
                    color: "#000",
                    padding: "18px",
                  }}
                >
                  INITIATE_SCAN_SEQUENCE
                </button>
                <button
                  type="button"
                  onClick={() => dispatch({ type: "SCAN_SUCCESS", report: SAMPLE_SCAN_REPORT })}
                  style={{
                    background: "transparent",
                    color: "var(--text-secondary)",
                    border: "1px solid rgba(255,255,255,0.16)",
                    padding: "12px",
                    fontSize: "11px",
                    letterSpacing: "1px",
                  }}
                >
                  VIEW_SAMPLE_REPORT
                </button>
              </div>

              {recentScans.length > 0 && (
                <div style={{ marginTop: "var(--space-lg)", borderTop: "1px solid rgba(255,255,255,0.08)", paddingTop: "var(--space-md)" }}>
                  <div style={{ fontFamily: "var(--font-display)", fontSize: "10px", color: "var(--text-secondary)", marginBottom: "8px", letterSpacing: "2px" }}>
                    RECENT_SCANS
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                    {recentScans.slice(0, 3).map((scan) => (
                      <button
                        key={scan.id}
                        type="button"
                        onClick={() => openSavedScan(scan.id)}
                        style={{
                          textAlign: "left",
                          background: "rgba(255,255,255,0.03)",
                          color: "var(--text-primary)",
                          padding: "8px 12px",
                          fontFamily: "var(--font-mono)",
                          fontSize: "12px",
                          display: "flex",
                          justifyContent: "space-between",
                        }}
                      >
                        <span>{scan.label || scan.repoUrl || scan.url || "Log scan"}</span>
                        <span style={{ color: "var(--text-secondary)" }}>{scan.status.toUpperCase()}</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {screen === "loading" && <TerminalLoading message={stageMessage} />}
      {screen === "report" && report && (
        <ReportDashboard report={report} onReset={() => dispatch({ type: "RESET_TO_INPUT" })} />
      )}
    </div>
  );
}
