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
}

export async function processScanJob(scanId: string, deps: ProcessScanDeps): Promise<void> {
  const input = await deps.repository.getScanInput(scanId);
  if (!input) {
    throw new Error(`Scan ${scanId} not found.`);
  }

  const registry = deps.registry ?? createDefaultCollectorRegistry();
  const rulesEngine = deps.rulesEngine ?? createDefaultRulesEngine();

  await deps.repository.markScanRunning(scanId);
  try {
    const result = await runScanPipeline(input, registry, rulesEngine);
    await deps.repository.saveScanResults({
      scanId,
      overallStatus: result.evaluation.overallStatus,
      aiAvailable: false,
      evidence: result.evidence,
      findings: result.evaluation.findings,
    });
  } catch (err) {
    const message = err instanceof Error ? redactDatabaseSecret(err.message) : "Worker failed";
    await deps.repository.markScanFailed(scanId, message);
    throw err;
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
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
}
