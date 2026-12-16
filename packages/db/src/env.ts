import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRootEnv = path.resolve(__dirname, "../../../.env");

dotenv.config({ path: repoRootEnv, quiet: true });

export function getDatabaseUrl(): string {
  const url = process.env.DATABASE_URL?.trim();
  if (!url) {
    throw new Error("DATABASE_URL is not configured.");
  }
  return url;
}

/**
 * Strip embedded credentials from Postgres connection error messages before logging.
 */
export function redactDatabaseSecret(message: string): string {
  return message.replace(/postgres(?:ql)?:\/\/[^\s]+/gi, "postgres://[REDACTED]");
}
