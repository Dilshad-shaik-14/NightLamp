import { fileURLToPath } from "node:url";
import express, { type Express } from "express";
import cors from "cors";
import { z } from "zod";
import {
  CreateScanInputSchema,
  type ScanProgressEvent,
  type ScanReport,
} from "@nightlamp/shared";
import {
  createDbPool,
  createJobQueue,
  enqueueScanJob,
  getDatabaseUrl,
  redactDatabaseSecret,
  ScanRepository,
} from "@nightlamp/db";

const UuidSchema = z.string().uuid();

export interface ApiDependencies {
  repository?: Pick<ScanRepository, "createScan" | "getScanReport" | "listRecentScans">;
  enqueueScan?: (scanId: string) => Promise<string | null>;
  ssePollIntervalMs?: number;
}

function stageForReport(report: ScanReport): { stage: string; message: string } {
  if (report.scan.status === "queued") {
    return { stage: "queued", message: "Scan queued for background worker..." };
  }
  if (report.scan.status === "running") {
    return { stage: "collectors", message: "Running dependency & diagnostic collectors..." };
  }
  if (report.scan.status === "completed") {
    return { stage: "completed", message: "Scan completed." };
  }
  return { stage: "failed", message: report.scan.error || "Scan failed." };
}

export function createApiApp(deps: ApiDependencies = {}): Express {
  const app = express();
  app.set("trust proxy", process.env.VERCEL ? 1 : false);
  app.use(cors({ origin: process.env.ALLOWED_ORIGINS?.split(",") ?? ["http://localhost:5173"] }));
  app.use(express.json({ limit: "64kb" }));

  app.get("/api/v2/health", (_req, res) => {
    res.json({ status: "ok", version: "2.0.0" });
  });

  app.post("/api/v2/scans/validate", (req, res) => {
    const parsed = CreateScanInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? "Invalid request" });
    }
    return res.status(200).json({ valid: true, input: parsed.data });
  });

  app.get("/api/v2/scans", async (_req, res) => {
    if (!deps.repository) {
      return res.status(503).json({ error: "Database is not configured." });
    }
    try {
      const scans = await deps.repository.listRecentScans(20);
      return res.status(200).json({ scans });
    } catch (err) {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Failed to list scans";
      console.error("Failed to list scans:", msg);
      return res.status(500).json({ error: "Failed to list scans." });
    }
  });

  app.post("/api/v2/scans", async (req, res) => {
    const parsed = CreateScanInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? "Invalid request" });
    }
    if (!deps.repository || !deps.enqueueScan) {
      return res.status(503).json({ error: "Database queue is not configured." });
    }

    try {
      const scan = await deps.repository.createScan({
        url: parsed.data.url || null,
        repoUrl: parsed.data.repoUrl || null,
        logs: parsed.data.logs,
      });
      await deps.enqueueScan(scan.id);
      return res.status(202).json({ scanId: scan.id, status: scan.status });
    } catch (err) {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Failed to queue scan";
      console.error("Failed to create scan:", msg);
      return res.status(500).json({ error: "Failed to queue scan." });
    }
  });

  app.get("/api/v2/scans/:id", async (req, res) => {
    const idCheck = UuidSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      return res.status(400).json({ error: "Invalid scan ID." });
    }
    if (!deps.repository) {
      return res.status(503).json({ error: "Database is not configured." });
    }

    try {
      const report: ScanReport | null = await deps.repository.getScanReport(idCheck.data);
      if (!report) {
        return res.status(404).json({ error: "Scan not found." });
      }
      return res.status(200).json(report);
    } catch (err) {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Failed to load scan";
      console.error("Failed to load scan:", msg);
      return res.status(500).json({ error: "Failed to load scan." });
    }
  });

  app.get("/api/v2/scans/:id/events", async (req, res) => {
    const idCheck = UuidSchema.safeParse(req.params.id);
    if (!idCheck.success) {
      return res.status(400).json({ error: "Invalid scan ID." });
    }
    if (!deps.repository) {
      return res.status(503).json({ error: "Database is not configured." });
    }

    const scanId = idCheck.data;
    const initial = await deps.repository.getScanReport(scanId);
    if (!initial) {
      return res.status(404).json({ error: "Scan not found." });
    }

    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    });

    let lastStatus = "";
    let closed = false;

    const sendEvent = (report: ScanReport) => {
      const { stage, message } = stageForReport(report);
      const payload: ScanProgressEvent = {
        scanId: report.scan.id,
        status: report.scan.status,
        stage,
        message,
        timestamp: new Date().toISOString(),
      };
      res.write(`event: progress\ndata: ${JSON.stringify(payload)}\n\n`);
      lastStatus = report.scan.status;
    };

    sendEvent(initial);
    if (initial.scan.status === "completed" || initial.scan.status === "failed") {
      res.end();
      return;
    }

    const intervalMs = deps.ssePollIntervalMs ?? 500;
    const timer = setInterval(() => {
      if (closed) return;
      void deps.repository!
        .getScanReport(scanId)
        .then((latest) => {
          if (closed || !latest) return;
          if (latest.scan.status !== lastStatus) {
            sendEvent(latest);
          }
          if (latest.scan.status === "completed" || latest.scan.status === "failed") {
            closed = true;
            clearInterval(timer);
            res.end();
          }
        })
        .catch(() => {
          if (!closed) {
            closed = true;
            clearInterval(timer);
            res.end();
          }
        });
    }, intervalMs);

    req.on("close", () => {
      closed = true;
      clearInterval(timer);
    });
  });

  return app;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const port = Number(process.env.PORT || 5001);
  const databaseUrl = getDatabaseUrl();
  const pool = createDbPool(databaseUrl);
  const boss = createJobQueue(databaseUrl);
  const repository = new ScanRepository(pool);

  await boss.start();
  const app = createApiApp({
    repository,
    enqueueScan: (scanId) => enqueueScanJob(boss, scanId),
  });

  app.listen(port, () => {
    console.log(`Nightlamp v2 API listening on http://localhost:${port}`);
  });
}
