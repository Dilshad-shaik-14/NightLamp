# Nightlamp v2 Accuracy & Coverage Benchmark

Measured by running planted-fault sample apps through `@nightlamp/collectors`, `@nightlamp/rules`, and `@nightlamp/explainer` (AI switched off, deterministic pipeline).

## Summary Metrics

| Metric | Measured Result |
| --- | --- |
| Total sample scenarios | 14 |
| Supported fault scenarios passed | 8 / 8 |
| Supported planted fault rules caught | 18 / 18 (100.0%) |
| Healthy baseline false positives | 0 / 1 (0.0%) |
| Known limitations confirmed missed | 5 / 5 |
| Every finding linked to evidence | Yes |

## What Nightlamp v2 Catches

| Scenario | Expected Status | Actual Status | Detected Rules |
| --- | --- | --- | --- |
| Healthy SaaS Baseline (Negative Control) | `healthy` | `healthy` | _none_ |
| Vulnerable Lockfile + EOL Node Runtime | `critical` | `critical` | osv-vulnerable-dependency, eol-node-engine |
| Missing Lockfile Fallback (Direct Package Vulnerability) | `warning` | `warning` | osv-vulnerable-dependency, missing-lockfile |
| Committed .env, Tracked node_modules & Undocumented Secret | `critical` | `critical` | committed-env-file, env-not-gitignored, committed-node-modules, undocumented-env-vars |
| Production HTTP 503 Outage | `critical` | `critical` | http-5xx-error |
| Expiring TLS Certificate + HTTP 429 Rate Limit | `warning` | `warning` | http-rate-limited, tls-expiring-soon |
| Expired TLS Certificate | `critical` | `critical` | tls-expired |
| All 6 Production Log Fault Classes + Secret Redaction | `critical` | `critical` | log-pattern-match:broken_webhook, log-pattern-match:expired_token, log-pattern-match:schema_drift, log-pattern-match:rate_limit_failure, log-pattern-match:silent_api_failure, log-pattern-match:deprecated_dependency |
| SSRF Private IP Guard (Never Reports Healthy) | `incomplete` | `incomplete` | _none_ |

## What Nightlamp v2 Currently Misses (Documented Gaps)

| Planted Fault Scenario | Observed Status | Why It Is Missed Today |
| --- | --- | --- |
| Known Gap: Python requirements.txt Vulnerability | `incomplete` | DependencyCollector only audits root npm package-lock.json/package.json and marks non-npm repos as not_checked. |
| Known Gap: Nested Monorepo Package Lockfile | `incomplete` | DependencyCollector probes rawBase/package-lock.json and rawBase/package.json only; nested workspace lockfiles are missed. |
| Known Gap: import.meta.env & Undocumented Env Beyond 8 Source Files | `healthy` | RepoConfigCollector only extracts process.env.<KEY> (missing import.meta.env) and caps source inspection at maxSourceFiles=8. |
| Known Gap: Unmatched Runtime Crash Log | `healthy` | LogCollector only flags its 6 deterministic failure regex families; arbitrary stack traces or TCP ECONNREFUSED lines are not matched. |
| Known Gap: Semantic Application Error Behind HTTP 200 | `healthy` | HttpTlsCollector intentionally inspects status codes and TLS cert dates without downloading or interpreting HTML/JSON bodies. |
