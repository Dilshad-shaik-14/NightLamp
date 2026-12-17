-- Fixed-window rate limit counters keyed by HMAC-SHA256 hash of client IP (never raw IPs).

CREATE TABLE IF NOT EXISTS rate_limits (
  key_hash text PRIMARY KEY,
  hit_count integer NOT NULL DEFAULT 1,
  reset_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_reset_at ON rate_limits (reset_at);
