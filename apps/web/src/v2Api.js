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

export async function fetchRecentScans() {
  const res = await fetch("/api/v2/scans");
  if (!res.ok) return [];
  const data = await res.json().catch(() => ({}));
  return Array.isArray(data.scans) ? data.scans : [];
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
 * Listen to one-way SSE progress events from GET /api/v2/scans/:id/events.
 */
export function waitForScanCompletion(scanId, onProgress) {
  return new Promise((resolve, reject) => {
    const es = new EventSource(`/api/v2/scans/${encodeURIComponent(scanId)}/events`);
    let settled = false;

    const finish = (fn, arg) => {
      if (settled) return;
      settled = true;
      es.close();
      fn(arg);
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
      finish(reject, new Error("Lost connection to scan progress stream."));
    };
  });
}
