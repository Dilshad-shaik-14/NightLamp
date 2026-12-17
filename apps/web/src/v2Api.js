export async function fetchV2Health() {
  try {
    const res = await fetch("/api/v2/health");
    if (!res.ok) return false;
    const data = await res.json().catch(() => ({}));
    return data.status === "ok";
  } catch {
    return false;
  }
}

export const RECENT_SCANS_STORAGE_KEY = "nightlamp_recent_scans";
const MAX_LOCAL_RECENT_SCANS = 5;

function getDefaultStorage() {
  try {
    return typeof window !== "undefined" ? window.localStorage : null;
  } catch {
    return null;
  }
}

export function loadLocalRecentScans(storage = getDefaultStorage()) {
  if (!storage || typeof storage.getItem !== "function") return [];
  try {
    const raw = storage.getItem(RECENT_SCANS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item) => item && typeof item.id === "string" && typeof item.label === "string")
      .slice(0, MAX_LOCAL_RECENT_SCANS);
  } catch {
    return [];
  }
}

export function saveLocalRecentScan(entry, storage = getDefaultStorage()) {
  const existing = loadLocalRecentScans(storage);
  const next = [
    {
      id: entry.id,
      label: entry.label || "Log scan",
      status: entry.status || "queued",
      createdAt: entry.createdAt || new Date().toISOString(),
    },
    ...existing.filter((item) => item.id !== entry.id),
  ].slice(0, MAX_LOCAL_RECENT_SCANS);

  if (storage && typeof storage.setItem === "function") {
    try {
      storage.setItem(RECENT_SCANS_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Ignore storage quota or private-mode write errors
    }
  }
  return next;
}

export async function startV2Scan(payload) {
  const res = await fetch("/api/v2/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export async function fetchScanReport(scanId) {
  const res = await fetch(`/api/v2/scans/${encodeURIComponent(scanId)}`);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Failed to load report (${res.status})`);
  }
  return data;
}

/**
 * Listen to one-way SSE progress events from GET /api/v2/scans/:id/events,
 * falling back to GET /api/v2/scans/:id polling if the stream drops in serverless.
 */
export function waitForScanCompletion(scanId, onProgress) {
  return new Promise((resolve, reject) => {
    const es = new EventSource(`/api/v2/scans/${encodeURIComponent(scanId)}/events`);
    let settled = false;
    let pollTimer = null;

    const finish = (fn, arg) => {
      if (settled) return;
      settled = true;
      if (pollTimer) clearInterval(pollTimer);
      es.close();
      fn(arg);
    };

    const startPollingFallback = () => {
      let attempts = 0;
      const pollOnce = async () => {
        if (settled) return;
        attempts += 1;
        try {
          const report = await fetchScanReport(scanId);
          const status = report?.scan?.status;
          onProgress?.({
            scanId,
            status,
            stage: status,
            message:
              status === "running"
                ? "Running dependency & diagnostic collectors..."
                : status === "completed"
                  ? "Scan completed."
                  : status === "failed"
                    ? report.scan.error || "Scan failed."
                    : "Scan queued for worker...",
          });
          if (status === "completed") {
            finish(resolve, report.scan);
          } else if (status === "failed") {
            finish(reject, new Error(report.scan.error || "Scan failed."));
          } else if (attempts >= 60) {
            finish(reject, new Error("Scan timed out while waiting for completion."));
          }
        } catch (err) {
          finish(reject, err instanceof Error ? err : new Error("Lost connection to scan progress."));
        }
      };

      void pollOnce();
      pollTimer = setInterval(() => {
        void pollOnce();
      }, 1000);
    };

    es.addEventListener("progress", (event) => {
      try {
        const parsed = JSON.parse(event.data);
        onProgress?.(parsed);
        if (parsed.status === "completed") {
          finish(resolve, parsed);
        } else if (parsed.status === "failed") {
          finish(reject, new Error(parsed.message || "Scan failed."));
        }
      } catch {
        // Ignore malformed frame and keep listening
      }
    });

    es.onerror = () => {
      if (settled) return;
      es.close();
      if (!pollTimer) {
        startPollingFallback();
      }
    };
  });
}
