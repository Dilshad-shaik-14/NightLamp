import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";

const currentDir =
  typeof import.meta?.url === "string" ? path.dirname(fileURLToPath(import.meta.url)) : __dirname;
const repoRootEnv = path.resolve(currentDir, "../../../.env");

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
