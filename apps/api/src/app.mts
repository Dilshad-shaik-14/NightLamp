import { attachDatabasePool, waitUntil } from "@vercel/functions";
import express, { type Express, type Request, type Response, type NextFunction } from "express";
import cors from "cors";
import { z } from "zod";
import {
  CreateScanInputSchema,
  redactLogText,
  redactUrlSecrets,
  type ScanProgressEvent,
  type ScanReport,
} from "@nightlamp/shared";
import {
  createDbPool,
  createJobQueue,
  enqueueScanJob,
  getDatabaseUrl,
  hashRateLimitKey,
  PostgresRateLimiter,
  redactDatabaseSecret,
  resolveRateLimitSecret,
  ScanRepository,
  type RateLimitStorePort,
} from "@nightlamp/db";
import { processScanJob } from "@nightlamp/worker";

const UuidSchema = z.string().uuid();

export type ScanRepositoryPort = Pick<
  ScanRepository,
  "createScan" | "getScanReport"
>;

export interface RuntimeScanDeps {
  repository: ScanRepositoryPort;
  enqueueScan: (scanId: string) => Promise<string | null>;
  rateLimitStore?: RateLimitStorePort;
}

export interface ApiDependencies {
  repository?: ScanRepositoryPort;
  enqueueScan?: (scanId: string) => Promise<string | null>;
  rateLimitStore?: RateLimitStorePort;
  resolveRuntimeDeps?: () => Promise<RuntimeScanDeps | null>;
  ssePollIntervalMs?: number;
  allowedOrigins?: string[];
  trustProxy?: boolean | number;
  rateLimitWindowMs?: number;
  rateLimitMax?: number;
}

export function parseAllowedOrigins(override?: string[]): string[] {
  if (Array.isArray(override)) {
    return override.map((o) => o.trim()).filter(Boolean);
  }

  const raw = process.env.ALLOWED_ORIGINS;
  const origins =
    raw && raw.trim()
      ? raw
          .split(",")
          .map((o) => o.trim())
          .filter(Boolean)
      : ["http://localhost:5173"];

  if (process.env.VERCEL) {
    for (const vercelHost of [
      process.env.VERCEL_URL,
      process.env.VERCEL_BRANCH_URL,
      process.env.VERCEL_PROJECT_PRODUCTION_URL,
    ]) {
      const clean = (vercelHost || "")
        .trim()
        .replace(/^https?:\/\//i, "")
        .replace(/\/+$/, "");
      if (clean) origins.push(`https://${clean}`);
    }
  }

  return origins;
}

export function isSameOriginOnVercel(req: Request, origin: string): boolean {
  if (!process.env.VERCEL) return false;
  const secFetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (secFetchSite && secFetchSite !== "same-origin") return false;
  const forwardedHost = String(req.headers["x-forwarded-host"] || "")
    .split(",")[0]
    .trim();
  const host = forwardedHost || String(req.headers.host || "").split(",")[0].trim();
  if (!host) return false;
  return origin === `${req.protocol}://${host}`;
}

export function parseTrustProxy(override?: boolean | number): boolean | number {
  if (override !== undefined) return override === true ? 1 : override;
  const raw = process.env.TRUST_PROXY;
  if (raw !== undefined && raw.trim() !== "") {
    if (raw.trim().toLowerCase() === "false") return false;
    const hops = Number(raw);
    if (Number.isInteger(hops) && hops > 0) return hops;
    return false;
  }
  return process.env.VERCEL ? 1 : false;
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

export function shouldUseInlineWorker(): boolean {
  const raw = process.env.INLINE_SCAN_WORKER?.trim().toLowerCase();
  if (raw === "true") return true;
  if (raw === "false") return false;
  return Boolean(process.env.VERCEL);
}

export type WorkerRepositoryPort = Pick<
  ScanRepository,
  "getScanInput" | "markScanRunning" | "saveScanResults" | "markScanFailed"
>;

export interface InlineWorkerOptions {
  scheduleBackground?: (promise: Promise<unknown>) => void;
  runScan?: typeof processScanJob;
}

/**
 * Schedules a scan directly inside the serverless invocation lifecycle (`waitUntil`)
 * when running all-in-one on Vercel without a separate worker container.
 */
export function createInlineEnqueueScan(
  repository: WorkerRepositoryPort,
  options: InlineWorkerOptions = {}
): (scanId: string) => Promise<string | null> {
  const scheduleBackground = options.scheduleBackground ?? ((p) => waitUntil(p));
  const runScan = options.runScan ?? processScanJob;

  return async (scanId: string) => {
    const work = runScan(scanId, { repository }).catch((err) => {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Inline scan failed";
      console.error("Inline scan execution error:", msg);
    });
    scheduleBackground(work);
    return "inline";
  };
}

export function createLazyRuntimeDeps(): () => Promise<RuntimeScanDeps | null> {
  let cachedPromise: Promise<RuntimeScanDeps | null> | null = null;

  return async () => {
    if (!process.env.DATABASE_URL?.trim()) {
      return null;
    }

    if (!cachedPromise) {
      cachedPromise = (async () => {
        const databaseUrl = getDatabaseUrl();
        const pool = createDbPool(databaseUrl);
        if (process.env.VERCEL) {
          attachDatabasePool(pool);
        }
        const repository = new ScanRepository(pool);
        const rateLimitStore = new PostgresRateLimiter(pool);

        if (shouldUseInlineWorker()) {
          return {
            repository,
            rateLimitStore,
            enqueueScan: createInlineEnqueueScan(repository),
          };
        }

        const boss = createJobQueue(databaseUrl);
        await boss.start();
        return {
          repository,
          rateLimitStore,
          enqueueScan: (scanId: string) => enqueueScanJob(boss, scanId),
        };
      })().catch((err) => {
        // Clear failed promise so subsequent requests can retry connecting.
        cachedPromise = null;
        throw err;
      });
    }

    return cachedPromise;
  };
}

export function createApiApp(deps: ApiDependencies = {}): Express {
  const app = express();
  const allowedOriginSet = new Set(parseAllowedOrigins(deps.allowedOrigins));
  const trustProxy = parseTrustProxy(deps.trustProxy);

  app.set("trust proxy", trustProxy);

  app.use((req, res, next) =>
    cors({
      origin(origin, callback) {
        if (!origin || allowedOriginSet.has(origin) || isSameOriginOnVercel(req, origin)) {
          return callback(null, true);
        }
        return callback(
          Object.assign(new Error("CORS origin not allowed."), { status: 403 })
        );
      },
    })(req, res, next)
  );

  app.use(express.json({ limit: "64kb" }));

  // Return clean JSON errors for CORS rejections and malformed/oversized JSON bodies.
  app.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, next: NextFunction) => {
    if (err && err.status === 403) {
      return res.status(403).json({ error: err.message });
    }
    if (err && err.type === "entity.too.large") {
      return res.status(413).json({ error: "Request body too large." });
    }
    if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
      return res.status(400).json({ error: "Invalid JSON body." });
    }
    return next(err);
  });

  const rateLimitWindowMs = deps.rateLimitWindowMs ?? 15 * 60 * 1000;
  const rateLimitMax = deps.rateLimitMax ?? (Number(process.env.RATE_LIMIT_MAX) || 20);
  const inMemorySecret = resolveRateLimitSecret();
  const inMemoryHits = new Map<string, { totalHits: number; resetAtMs: number }>();
  const fallbackRateLimitStore: RateLimitStorePort | null =
    !deps.rateLimitStore && !deps.resolveRuntimeDeps
      ? {
          async consume(rawKey: string, windowMs: number) {
            const nowMs = Date.now();
            const keyHash = hashRateLimitKey(rawKey, inMemorySecret);
            const existing = inMemoryHits.get(keyHash);
            if (!existing || existing.resetAtMs <= nowMs) {
              const resetAtMs = nowMs + windowMs;
              inMemoryHits.set(keyHash, { totalHits: 1, resetAtMs });
              return { totalHits: 1, resetAt: new Date(resetAtMs) };
            }
            existing.totalHits += 1;
            return { totalHits: existing.totalHits, resetAt: new Date(existing.resetAtMs) };
          },
        }
      : null;

  const getRuntimeDeps = async (): Promise<Partial<RuntimeScanDeps>> => {
    if (deps.repository) {
      return {
        repository: deps.repository,
        enqueueScan: deps.enqueueScan,
        rateLimitStore: deps.rateLimitStore,
      };
    }
    if (deps.resolveRuntimeDeps) {
      return (await deps.resolveRuntimeDeps()) ?? {};
    }
    return {};
  };

  const scanLimiter = async (req: Request, res: Response, next: NextFunction) => {
    try {
      let store = deps.rateLimitStore;
      if (!store && deps.resolveRuntimeDeps) {
        const runtime = await getRuntimeDeps();
        store = runtime.rateLimitStore;
      }
      if (!store) {
        store = fallbackRateLimitStore ?? undefined;
      }
      if (!store) {
        return next();
      }

      const clientIp = req.ip || req.socket.remoteAddress || "unknown";
      const result = await store.consume(clientIp, rateLimitWindowMs);
      const remaining = Math.max(0, rateLimitMax - result.totalHits);
      const retryAfterSec = Math.max(1, Math.ceil((result.resetAt.getTime() - Date.now()) / 1000));

      res.setHeader("RateLimit-Limit", String(rateLimitMax));
      res.setHeader("RateLimit-Remaining", String(remaining));
      res.setHeader("RateLimit-Reset", String(retryAfterSec));

      if (result.totalHits > rateLimitMax) {
        res.setHeader("Retry-After", String(retryAfterSec));
        return res.status(429).json({ error: "Too many requests. Please try again later." });
      }
      return next();
    } catch (err) {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Database unavailable";
      console.error("Rate limit store error:", msg);
      return res.status(503).json({ error: "Database queue is unavailable." });
    }
  };

  app.get("/api/v2/health", (_req, res) => {
    res.json({
      status: "ok",
      version: "2.0.0",
      databaseConfigured: Boolean(deps.repository || process.env.DATABASE_URL?.trim()),
    });
  });

  app.post("/api/v2/scans/validate", (req, res) => {
    const parsed = CreateScanInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? "Invalid request" });
    }
    return res.status(200).json({
      valid: true,
      input: {
        url: redactUrlSecrets(parsed.data.url) ?? "",
        repoUrl: redactUrlSecrets(parsed.data.repoUrl) ?? "",
        logs: redactLogText(parsed.data.logs),
      },
    });
  });

  app.post("/api/v2/scans", scanLimiter, async (req, res) => {
    const parsed = CreateScanInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? "Invalid request" });
    }

    let runtime: Partial<RuntimeScanDeps>;
    try {
      runtime = await getRuntimeDeps();
    } catch (err) {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Database unavailable";
      console.error("Database connection error:", msg);
      return res.status(503).json({ error: "Database queue is unavailable." });
    }

    if (!runtime.repository || !runtime.enqueueScan) {
      return res.status(503).json({ error: "Database queue is not configured." });
    }

    try {
      const scan = await runtime.repository.createScan({
        url: redactUrlSecrets(parsed.data.url || null),
        repoUrl: redactUrlSecrets(parsed.data.repoUrl || null),
        logs: redactLogText(parsed.data.logs),
      });
      await runtime.enqueueScan(scan.id);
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

    let runtime: Partial<RuntimeScanDeps>;
    try {
      runtime = await getRuntimeDeps();
    } catch (err) {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Database unavailable";
      console.error("Database connection error:", msg);
      return res.status(503).json({ error: "Database is unavailable." });
    }

    if (!runtime.repository) {
      return res.status(503).json({ error: "Database is not configured." });
    }

    try {
      const report: ScanReport | null = await runtime.repository.getScanReport(idCheck.data);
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

    let runtime: Partial<RuntimeScanDeps>;
    try {
      runtime = await getRuntimeDeps();
    } catch (err) {
      const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Database unavailable";
      console.error("Database connection error:", msg);
      return res.status(503).json({ error: "Database is unavailable." });
    }

    if (!runtime.repository) {
      return res.status(503).json({ error: "Database is not configured." });
    }

    const repository = runtime.repository;
    const scanId = idCheck.data;
    const initial = await repository.getScanReport(scanId);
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
      void repository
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

export function createServerlessApiApp(): Express {
  return createApiApp({ resolveRuntimeDeps: createLazyRuntimeDeps() });
}

const serverlessApp: Express = createServerlessApiApp();
export default serverlessApp;

export async function startLocalServer(port = Number(process.env.PORT || 5001)): Promise<void> {
  const databaseUrl = getDatabaseUrl();
  const pool = createDbPool(databaseUrl);
  const boss = createJobQueue(databaseUrl);
  const repository = new ScanRepository(pool);
  const rateLimitStore = new PostgresRateLimiter(pool);

  await boss.start();
  const app = createApiApp({
    repository,
    rateLimitStore,
    enqueueScan: (scanId) => enqueueScanJob(boss, scanId),
  });

  app.listen(port, () => {
    console.log(`Nightlamp v2 API listening on http://localhost:${port}`);
  });
}
