import type { CollectorInput, EvidenceRecord } from "@nightlamp/shared";
import { CollectorRegistry } from "@nightlamp/collectors";
import { RulesEngine, type RulesEvaluation } from "@nightlamp/rules";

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
