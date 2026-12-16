import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface QueryResultLike<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number | null;
}

export interface DbClient {
  query<T extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params?: unknown[]
  ): Promise<QueryResultLike<T>>;
}

export interface DbPool extends DbClient {
  connect(): Promise<DbClient & { release(): void }>;
  end(): Promise<void>;
}

const currentDir =
  typeof import.meta?.url === "string" ? path.dirname(fileURLToPath(import.meta.url)) : __dirname;
export const DEFAULT_MIGRATIONS_DIR = path.resolve(currentDir, "../migrations");

/**
 * Apply pending SQL migrations in filename order inside per-file transactions.
 */
export async function runMigrations(
  pool: Pick<DbPool, "query" | "connect">,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR
): Promise<string[]> {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT now()
    )
  `);

  const entries = await fs.readdir(migrationsDir);
  const files = entries.filter((name) => name.endsWith(".sql")).sort();
  const appliedResult = await pool.query<{ id: string }>("SELECT id FROM schema_migrations");
  const applied = new Set(appliedResult.rows.map((r) => r.id));

  const newlyApplied: string[] = [];

  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = await fs.readFile(path.join(migrationsDir, file), "utf8");
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(sql);
      await client.query("INSERT INTO schema_migrations (id) VALUES ($1)", [file]);
      await client.query("COMMIT");
      newlyApplied.push(file);
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  return newlyApplied;
}
