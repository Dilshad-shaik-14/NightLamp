import { PgBoss, type Job } from "pg-boss";

export const SCAN_QUEUE_NAME = "scan.run";

export interface ScanJobPayload {
  scanId: string;
}

export function createJobQueue(connectionString: string): PgBoss {
  return new PgBoss({ connectionString });
}

export async function enqueueScanJob(boss: PgBoss, scanId: string): Promise<string | null> {
  await boss.createQueue(SCAN_QUEUE_NAME);
  return boss.send(SCAN_QUEUE_NAME, { scanId });
}

export async function registerScanWorker(
  boss: PgBoss,
  handler: (job: Job<ScanJobPayload>) => Promise<void>
): Promise<string> {
  await boss.createQueue(SCAN_QUEUE_NAME);
  return boss.work<ScanJobPayload>(SCAN_QUEUE_NAME, async (jobs) => {
    for (const job of jobs) {
      await handler(job);
    }
  });
}
