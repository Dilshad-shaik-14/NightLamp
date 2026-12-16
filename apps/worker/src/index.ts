import { fileURLToPath } from "node:url";
import type { CollectorInput, EvidenceRecord } from "@nightlamp/shared";
import { CollectorRegistry, createDefaultCollectorRegistry } from "@nightlamp/collectors";
import {
  createDbPool,
  createJobQueue,
  getDatabaseUrl,
  redactDatabaseSecret,
  registerScanWorker,
  ScanRepository,
} from "@nightlamp/db";
import {
  explainFindings,
  type ExplainedFinding,
  type ExplainerOptions,
} from "@nightlamp/explainer";
import { createDefaultRulesEngine, RulesEngine, type RulesEvaluation } from "@nightlamp/rules";

export interface ScanPipelineResult {
  evidence: EvidenceRecord[];
  evaluation: RulesEvaluation;
}

/**
 * Core worker execution pipeline: gathers evidence from collectors, then evaluates rules.
 * Runs independently of AI availability.
 */
export async function runScanPipeline(
  input: CollectorInput,
  registry: CollectorRegistry,
  rulesEngine: RulesEngine
): Promise<ScanPipelineResult> {
  const evidence = await registry.runAll(input);
  const evaluation = rulesEngine.evaluate(evidence);
  return { evidence, evaluation };
}

export interface ProcessScanDeps {
  repository: Pick<
    ScanRepository,
    "getScanInput" | "markScanRunning" | "saveScanResults" | "markScanFailed"
  >;
  registry?: CollectorRegistry;
  rulesEngine?: RulesEngine;
  explainerOptions?: ExplainerOptions;
}

export async function processScanJob(scanId: string, deps: ProcessScanDeps): Promise<void> {
  const input = await deps.repository.getScanInput(scanId);
  if (!input) {
    throw new Error(`Scan ${scanId} not found.`);
  }

  const registry = deps.registry ?? createDefaultCollectorRegistry();
  const rulesEngine = deps.rulesEngine ?? createDefaultRulesEngine();
  const explainerOptions: ExplainerOptions = deps.explainerOptions ?? {
    apiKey: process.env.GEMINI_API_KEY,
  };

  await deps.repository.markScanRunning(scanId);
  try {
    const result = await runScanPipeline(input, registry, rulesEngine);
    const explained: { findings: ExplainedFinding[]; aiAvailable: boolean } =
      await explainFindings(result.evaluation.findings, result.evidence, explainerOptions);

    await deps.repository.saveScanResults({
      scanId,
      overallStatus: result.evaluation.overallStatus,
      aiAvailable: explained.aiAvailable,
      evidence: result.evidence,
      findings: explained.findings,
    });
  } catch (err) {
    const message = err instanceof Error ? redactDatabaseSecret(err.message) : "Worker failed";
    await deps.repository.markScanFailed(scanId, message);
    throw err;
  }
}

const isMain =
  typeof import.meta?.url === "string" &&
  Boolean(process.argv[1]) &&
  fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  void (async () => {
    const databaseUrl = getDatabaseUrl();
    const pool = createDbPool(databaseUrl);
    const boss = createJobQueue(databaseUrl);
    const repository = new ScanRepository(pool);
    const registry = createDefaultCollectorRegistry();
    const rulesEngine = createDefaultRulesEngine();

    await boss.start();
    await registerScanWorker(boss, async (job) => {
      await processScanJob(job.data.scanId, { repository, registry, rulesEngine });
    });
    console.log("Nightlamp v2 worker listening for scan.run jobs");
  })().catch((err) => {
    console.error("Failed to start Nightlamp v2 worker:", err);
    process.exit(1);
  });
}
