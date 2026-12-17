import { Pool } from "pg";
import { getDatabaseUrl } from "./env.js";

export * from "./env.js";
export * from "./migrate.js";
export * from "./rateLimit.js";
export * from "./repository.js";
export * from "./queue.js";

export function createDbPool(connectionString: string = getDatabaseUrl()): Pool {
  return new Pool({ connectionString });
}
