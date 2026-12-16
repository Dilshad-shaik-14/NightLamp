import { Pool } from "pg";
import { getDatabaseUrl, redactDatabaseSecret } from "./env.js";
import { runMigrations } from "./migrate.js";

async function main() {
  const pool = new Pool({ connectionString: getDatabaseUrl() });
  try {
    const applied = await runMigrations(pool);
    console.log(
      applied.length > 0
        ? `Applied migrations: ${applied.join(", ")}`
        : "Database schema is already up to date."
    );
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  const msg = err instanceof Error ? redactDatabaseSecret(err.message) : "Migration failed";
  console.error("Migration error:", msg);
  process.exit(1);
});
