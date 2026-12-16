import { randomUUID } from "node:crypto";
import type {
  Collector,
  CollectorInput,
  CollectorOutput,
  CollectorType,
  EvidenceRecord,
} from "@nightlamp/shared";
import { DependencyCollector, type DependencyCollectorOptions } from "./dependency.js";
import { HttpTlsCollector, type HttpTlsCollectorOptions } from "./httpTls.js";
import { LogCollector } from "./logs.js";

export * from "./dependency.js";
export * from "./httpTls.js";
export * from "./logs.js";

export function createNotCheckedOutput(
  collector: CollectorType,
  summary: string
): CollectorOutput {
  return {
    collector,
    status: "not_checked",
    summary,
    data: {},
  };
}

/**
 * Uniform runner for all v2 collectors.
 * Turns any collector failure into an explicit `error` evidence row instead of crashing the scan.
 */
export class CollectorRegistry {
  private readonly collectors: Collector[] = [];

  register(collector: Collector): this {
    this.collectors.push(collector);
    return this;
  }

  list(): readonly Collector[] {
    return this.collectors;
  }

  async runAll(input: CollectorInput): Promise<EvidenceRecord[]> {
    const results = await Promise.all(
      this.collectors.map(async (collector): Promise<EvidenceRecord> => {
        try {
          const output = await collector.collect(input);
          return {
            id: randomUUID(),
            collector: output.collector,
            status: output.status,
            summary: output.summary,
            data: output.data,
          };
        } catch (err) {
          const message = err instanceof Error ? err.message : "Collector failed";
          return {
            id: randomUUID(),
            collector: collector.name,
            status: "error",
            summary: `Collector failed: ${message}`,
            data: { error: message },
          };
        }
      })
    );
    return results;
  }
}

function makeUnimplementedCollector(name: CollectorType, reason: string): Collector {
  return {
    name,
    async collect() {
      return createNotCheckedOutput(name, reason);
    },
  };
}

/**
 * Default v2 collector registry. Unimplemented Phase 4 checks explicitly report `not_checked`.
 */
export function createDefaultCollectorRegistry(
  depOptions: DependencyCollectorOptions = {},
  httpTlsOptions: HttpTlsCollectorOptions = {}
): CollectorRegistry {
  return new CollectorRegistry()
    .register(new DependencyCollector(depOptions))
    .register(new HttpTlsCollector(httpTlsOptions))
    .register(new LogCollector())
    .register(makeUnimplementedCollector("repo_config", "Repository config check not enabled yet."));
}
