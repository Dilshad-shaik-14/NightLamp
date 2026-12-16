import { fileURLToPath } from "node:url";
import express, { type Express } from "express";
import cors from "cors";
import { CreateScanInputSchema } from "@nightlamp/shared";

export function createApiApp(): Express {
  const app = express();
  app.use(cors({ origin: process.env.ALLOWED_ORIGINS?.split(",") ?? ["http://localhost:5173"] }));
  app.use(express.json({ limit: "64kb" }));

  app.get("/api/v2/health", (_req, res) => {
    res.json({ status: "ok", version: "2.0.0" });
  });

  // Temporary validation preview until Step 3 wires PostgreSQL + pg-boss enqueueing.
  app.post("/api/v2/scans/validate", (req, res) => {
    const parsed = CreateScanInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message ?? "Invalid request" });
    }
    return res.status(200).json({ valid: true, input: parsed.data });
  });

  return app;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const port = Number(process.env.PORT || 5001);
  const app = createApiApp();
  app.listen(port, () => {
    console.log(`Nightlamp v2 API listening on http://localhost:${port}`);
  });
}
