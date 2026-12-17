import { createHash, createHmac, randomBytes } from "node:crypto";
import type { DbPool } from "./migrate.js";

export interface RateLimitConsumeResult {
  totalHits: number;
  resetAt: Date;
}

export interface RateLimitStorePort {
  consume(rawKey: string, windowMs: number): Promise<RateLimitConsumeResult>;
}

export interface PostgresRateLimiterOptions {
  secret?: string | Buffer;
  nowFn?: () => number;
}

interface RateLimitRow extends Record<string, unknown> {
  hit_count: number;
  reset_at: Date | string;
}

/**
 * Compute a one-way keyed HMAC-SHA256 digest of a rate-limit client key (e.g. IP address).
 */
export function hashRateLimitKey(rawKey: string, secret: string | Buffer): string {
  return createHmac("sha256", secret).update(rawKey).digest("hex");
}

/**
 * Derive a persistent deployment-wide HMAC key for rate-limit hashing.
 * Uses RATE_LIMIT_SECRET when set, or derives deterministically from DATABASE_URL
 * so serverless instances share the same key without storing raw IPs.
 */
export function resolveRateLimitSecret(explicitSecret?: string): Buffer {
  const trimmed = explicitSecret?.trim() || process.env.RATE_LIMIT_SECRET?.trim();
  if (trimmed) {
    return createHash("sha256").update(trimmed).digest();
  }
  const dbUrl = process.env.DATABASE_URL?.trim();
  if (dbUrl) {
    return createHash("sha256").update(`nightlamp-rate-limit:${dbUrl}`).digest();
  }
  return randomBytes(32);
}

/**
 * PostgreSQL-backed fixed-window rate limiter keyed by HMAC-SHA256 hashed IPs.
 */
export class PostgresRateLimiter implements RateLimitStorePort {
  private readonly secret: string | Buffer;
  private readonly nowFn: () => number;
  private readonly hasCustomClock: boolean;

  constructor(
    private readonly pool: Pick<DbPool, "query">,
    options: PostgresRateLimiterOptions = {}
  ) {
    this.secret = options.secret ?? resolveRateLimitSecret();
    this.hasCustomClock = typeof options.nowFn === "function";
    this.nowFn = options.nowFn ?? Date.now;
  }

  async consume(rawKey: string, windowMs: number): Promise<RateLimitConsumeResult> {
    const nowMs = this.nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const nextResetIso = new Date(nowMs + windowMs).toISOString();
    const keyHash = hashRateLimitKey(rawKey, this.secret);

    const res = await this.pool.query<RateLimitRow>(
      `INSERT INTO rate_limits (key_hash, hit_count, reset_at)
       VALUES ($1, 1, $2)
       ON CONFLICT (key_hash) DO UPDATE
       SET
         hit_count = CASE
           WHEN rate_limits.reset_at <= $3 THEN 1
           ELSE rate_limits.hit_count + 1
         END,
         reset_at = CASE
           WHEN rate_limits.reset_at <= $3 THEN $2
           ELSE rate_limits.reset_at
         END
       RETURNING hit_count, reset_at`,
      [keyHash, nextResetIso, nowIso]
    );

    if (!this.hasCustomClock && Math.random() < 0.02) {
      void this.cleanupExpired(nowMs).catch(() => {});
    }

    const row = res.rows[0];
    return {
      totalHits: Number(row.hit_count),
      resetAt: new Date(String(row.reset_at)),
    };
  }

  async cleanupExpired(nowMs: number = this.nowFn()): Promise<void> {
    await this.pool.query("DELETE FROM rate_limits WHERE reset_at <= $1", [
      new Date(nowMs).toISOString(),
    ]);
  }
}
