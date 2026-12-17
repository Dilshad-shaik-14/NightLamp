import type { CollectorInput, OverallStatus } from "@nightlamp/shared";

export type ScenarioCategory = "negative_control" | "supported_fault" | "known_limitation";

export interface PlantedOsvVulnerability {
  id: string;
  severity: "CRITICAL" | "HIGH" | "MODERATE" | "LOW";
  summary: string;
  fixedVersion?: string;
  aliases?: string[];
}

export interface HttpSimulationSpec {
  statusCode: number;
  tlsDaysRemaining?: number;
  errorMessage?: string;
  publicIp?: string;
}

export interface PlantedFaultScenario {
  id: string;
  name: string;
  category: ScenarioCategory;
  description: string;
  input: CollectorInput;
  defaultBranch?: string;
  repoFiles?: Record<string, string>;
  osvVulnsByPackage?: Record<string, PlantedOsvVulnerability[]>;
  httpSpec?: HttpSimulationSpec;
  expectedStatus: OverallStatus;
  expectedRuleIds: string[];
  /**
   * Populated for `known_limitation` scenarios to document real planted faults
   * that Nightlamp v2.0 does not yet detect.
   */
  plantedGapReason?: string;
}

export const BENCHMARK_NOW_MS = Date.parse("2026-12-16T00:00:00.000Z");

const CLEAN_LOCKFILE = JSON.stringify({
  name: "sample-saas-app",
  lockfileVersion: 3,
  packages: {
    "": { name: "sample-saas-app", version: "1.0.0" },
    "node_modules/zod": { version: "3.24.2" },
    "node_modules/pg": { version: "8.13.1" },
  },
});

const CLEAN_PACKAGE_JSON = JSON.stringify({
  name: "sample-saas-app",
  version: "1.0.0",
  engines: { node: ">=22" },
  dependencies: { zod: "3.24.2", pg: "8.13.1" },
});

const CLEAN_GITIGNORE = "node_modules/\ndist/\n.env\n.env.*\n!.env.example\n";

export function buildPlantedFaultScenarios(): PlantedFaultScenario[] {
  return [
    {
      id: "healthy-saas-baseline",
      name: "Healthy SaaS Baseline (Negative Control)",
      category: "negative_control",
      description:
        "Clean lockfile, active Node LTS, ignored .env, documented env vars, HTTP 200 with 75d TLS, and healthy info logs.",
      input: {
        scanId: "60000001-0000-4000-8000-000000000001",
        url: "https://healthy.example.com",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: [
          "[2026-12-16T00:01:00Z] INFO Server listening on port 3000",
          "[2026-12-16T00:02:00Z] INFO Healthcheck passed (db=ok, queue=ok)",
        ].join("\n"),
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
        ".env.example": "DATABASE_URL=postgres://user:pass@localhost:5432/app\n",
        "src/server.ts": "export const dbUrl = process.env.DATABASE_URL;\n",
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 75 },
      expectedStatus: "healthy",
      expectedRuleIds: [],
    },
    {
      id: "vulnerable-lockfile-eol-node",
      name: "Vulnerable Lockfile + EOL Node Runtime",
      category: "supported_fault",
      description:
        "Planted vulnerable lodash@4.17.20 in package-lock.json paired with end-of-life Node 16 engine.",
      input: {
        scanId: "60000002-0000-4000-8000-000000000002",
        url: "https://legacy-node.example.com",
        repoUrl: "https://github.com/acme/legacy-node-app",
        logs: "[2026-12-16T00:05:00Z] INFO Booting worker",
      },
      repoFiles: {
        "package-lock.json": JSON.stringify({
          name: "legacy-node-app",
          lockfileVersion: 3,
          packages: {
            "": { name: "legacy-node-app", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.20" },
          },
        }),
        "package.json": JSON.stringify({
          name: "legacy-node-app",
          engines: { node: ">=16" },
          dependencies: { lodash: "4.17.20" },
        }),
        ".gitignore": CLEAN_GITIGNORE,
      },
      osvVulnsByPackage: {
        "lodash@4.17.20": [
          {
            id: "GHSA-35jh-r3h4-6jhm",
            aliases: ["CVE-2021-23337"],
            severity: "HIGH",
            summary: "Command injection in lodash template function",
            fixedVersion: "4.17.21",
          },
        ],
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 90 },
      expectedStatus: "critical",
      expectedRuleIds: ["osv-vulnerable-dependency", "eol-node-engine"],
    },
    {
      id: "missing-lockfile-pinned-pkg",
      name: "Missing Lockfile Fallback (Direct Package Vulnerability)",
      category: "supported_fault",
      description:
        "No package-lock.json exists; direct vulnerable dependency in package.json is caught and partial coverage is surfaced.",
      input: {
        scanId: "60000003-0000-4000-8000-000000000003",
        url: "https://nolock.example.com",
        repoUrl: "https://github.com/acme/no-lockfile-app",
        logs: "[2026-12-16T00:05:00Z] INFO Ready",
      },
      repoFiles: {
        "package.json": JSON.stringify({
          name: "no-lockfile-app",
          engines: { node: ">=22" },
          dependencies: { express: "4.17.1" },
        }),
        ".gitignore": CLEAN_GITIGNORE,
      },
      osvVulnsByPackage: {
        "express@4.17.1": [
          {
            id: "GHSA-rv95-896h-c2vc",
            aliases: ["CVE-2024-29041"],
            severity: "MODERATE",
            summary: "Express open redirect via malformed URL",
            fixedVersion: "4.19.2",
          },
        ],
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 90 },
      expectedStatus: "warning",
      expectedRuleIds: ["osv-vulnerable-dependency", "missing-lockfile"],
    },
    {
      id: "exposed-env-and-repo-hygiene",
      name: "Committed .env, Tracked node_modules & Undocumented Secret",
      category: "supported_fault",
      description:
        "Repository leaks .env.production, omits .env from .gitignore, tracks node_modules, and uses undocumented process.env key.",
      input: {
        scanId: "60000004-0000-4000-8000-000000000004",
        url: "https://hygiene.example.com",
        repoUrl: "https://github.com/acme/leaky-repo",
        logs: "[2026-12-16T00:05:00Z] INFO App started",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": "dist/\n",
        ".env.production": "GEMINI_API_KEY=AIzaSyDummyLeakedSecret123456\n",
        ".env.example": "DATABASE_URL=\n",
        "node_modules/zod/index.js": "// tracked build artifact\n",
        "src/billing.ts":
          "export const stripeSecret = process.env.STRIPE_WEBHOOK_SECRET;\nexport const db = process.env.DATABASE_URL;\n",
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 60 },
      expectedStatus: "critical",
      expectedRuleIds: [
        "committed-env-file",
        "env-not-gitignored",
        "committed-node-modules",
        "undocumented-env-vars",
      ],
    },
    {
      id: "http-503-outage",
      name: "Production HTTP 503 Outage",
      category: "supported_fault",
      description: "Live endpoint returns HTTP 503 Service Unavailable with healthy TLS.",
      input: {
        scanId: "60000005-0000-4000-8000-000000000005",
        url: "https://down.example.com",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: "[2026-12-16T00:05:00Z] INFO Health probe",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      httpSpec: { statusCode: 503, tlsDaysRemaining: 80 },
      expectedStatus: "critical",
      expectedRuleIds: ["http-5xx-error"],
    },
    {
      id: "tls-expiring-and-rate-limit",
      name: "Expiring TLS Certificate + HTTP 429 Rate Limit",
      category: "supported_fault",
      description:
        "Endpoint returns HTTP 429 and presents a TLS certificate expiring in 10 days (within 30-day warning window).",
      input: {
        scanId: "60000006-0000-4000-8000-000000000006",
        url: "https://throttled.example.com",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: "[2026-12-16T00:05:00Z] INFO Polling",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      httpSpec: { statusCode: 429, tlsDaysRemaining: 10 },
      expectedStatus: "warning",
      expectedRuleIds: ["http-rate-limited", "tls-expiring-soon"],
    },
    {
      id: "tls-expired-cert",
      name: "Expired TLS Certificate",
      category: "supported_fault",
      description: "Server presents a TLS certificate whose valid_to date expired 4 days ago.",
      input: {
        scanId: "60000007-0000-4000-8000-000000000007",
        url: "https://expired-cert.example.com",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: "[2026-12-16T00:05:00Z] INFO TLS probe",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: -4 },
      expectedStatus: "critical",
      expectedRuleIds: ["tls-expired"],
    },
    {
      id: "production-log-failures-with-secrets",
      name: "All 6 Production Log Fault Classes + Secret Redaction",
      category: "supported_fault",
      description:
        "Planted logs containing webhook signature mismatch, expired OAuth token, Prisma schema drift, 429 rate limit, silent 200 empty body, and deprecation warning alongside raw secrets.",
      input: {
        scanId: "60000008-0000-4000-8000-000000000008",
        url: "https://logs-failing.example.com",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: [
          "ERROR Stripe webhook signature verification failed: No signatures found matching expected signature whsec_FakeTestSecret987654321",
          "ERROR OAuth refresh_token expired: invalid_grant for Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig1234",
          "ERROR Prisma P2022: column users.billing_tier does not exist in postgresql://app:supersecret@db.internal:5432/prod",
          "WARN Upstream returned 429 Too Many Requests; quota exceeded for key sk_live_FakeStripeKey987654",
          "WARN Payment gateway returned 200 with error payload / empty response for ops@acme.example",
          "DeprecationWarning: Legacy v1 API endpoint is sunsetting next month; upgrade to v2",
        ].join("\n"),
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 90 },
      expectedStatus: "critical",
      expectedRuleIds: [
        "log-pattern-match:broken_webhook",
        "log-pattern-match:expired_token",
        "log-pattern-match:schema_drift",
        "log-pattern-match:rate_limit_failure",
        "log-pattern-match:silent_api_failure",
        "log-pattern-match:deprecated_dependency",
      ],
    },
    {
      id: "ssrf-private-url-blocked",
      name: "SSRF Private IP Guard (Never Reports Healthy)",
      category: "supported_fault",
      description:
        "Private/loopback URL is blocked by SSRF validation and recorded as error evidence so status stays incomplete rather than healthy.",
      input: {
        scanId: "60000009-0000-4000-8000-000000000009",
        url: "http://127.0.0.1:8080/internal",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: "[2026-12-16T00:05:00Z] INFO Healthy logs",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      expectedStatus: "incomplete",
      expectedRuleIds: [],
    },
    {
      id: "miss-python-requirements",
      name: "Known Gap: Python requirements.txt Vulnerability",
      category: "known_limitation",
      description:
        "Python app with vulnerable Flask==0.12.2 in requirements.txt and no Node package files.",
      input: {
        scanId: "60000010-0000-4000-8000-000000000010",
        url: "https://python-app.example.com",
        repoUrl: "https://github.com/acme/python-flask-app",
        logs: "[2026-12-16T00:05:00Z] INFO Gunicorn started",
      },
      repoFiles: {
        "requirements.txt": "Flask==0.12.2\nWerkzeug==0.14.1\n",
        ".gitignore": ".env\n__pycache__/\n",
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 60 },
      expectedStatus: "incomplete",
      expectedRuleIds: [],
      plantedGapReason:
        "DependencyCollector only audits npm package-lock.json/package.json and marks non-npm repos as not_checked.",
    },
    {
      id: "nested-monorepo-lockfile",
      name: "Nested Monorepo Package Lockfile",
      category: "supported_fault",
      description:
        "Monorepo keeps vulnerable lodash@4.17.20 in apps/api/package-lock.json with no root lockfile.",
      input: {
        scanId: "60000011-0000-4000-8000-000000000011",
        url: "https://monorepo.example.com",
        repoUrl: "https://github.com/acme/nested-monorepo",
        logs: "[2026-12-16T00:05:00Z] INFO Worker up",
      },
      repoFiles: {
        "apps/api/package-lock.json": JSON.stringify({
          name: "api",
          lockfileVersion: 3,
          packages: {
            "": { name: "api", version: "1.0.0" },
            "node_modules/lodash": { version: "4.17.20" },
          },
        }),
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      osvVulnsByPackage: {
        "lodash@4.17.20": [
          {
            id: "GHSA-35jh-r3h4-6jhm",
            severity: "HIGH",
            summary: "Command injection in lodash",
          },
        ],
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 60 },
      expectedStatus: "critical",
      expectedRuleIds: ["osv-vulnerable-dependency"],
    },
    {
      id: "vite-env-and-deep-file",
      name: "Vite import.meta.env & Undocumented Env Beyond 8 Source Files",
      category: "supported_fault",
      description:
        "App uses import.meta.env.VITE_MAP_TOKEN plus an undocumented process.env key in a 9th source file.",
      input: {
        scanId: "60000012-0000-4000-8000-000000000012",
        url: "https://vite-app.example.com",
        repoUrl: "https://github.com/acme/vite-deep-env",
        logs: "[2026-12-16T00:05:00Z] INFO Vite preview ready",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
        ".env.example": "PUBLIC_URL=\n",
        "src/f01.ts": "export const vite = import.meta.env.VITE_MAP_TOKEN;\n",
        "src/f02.ts": "export const a2 = 2;\n",
        "src/f03.ts": "export const a3 = 3;\n",
        "src/f04.ts": "export const a4 = 4;\n",
        "src/f05.ts": "export const a5 = 5;\n",
        "src/f06.ts": "export const a6 = 6;\n",
        "src/f07.ts": "export const a7 = 7;\n",
        "src/f08.ts": "export const a8 = 8;\n",
        "src/f09_late.ts": "export const missedSecret = process.env.UNDOCUMENTED_NINTH_KEY;\n",
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 60 },
      expectedStatus: "healthy",
      expectedRuleIds: ["undocumented-env-vars"],
    },
    {
      id: "miss-env-beyond-source-limit",
      name: "Known Gap: Undocumented Env Beyond 24 Source Files",
      category: "known_limitation",
      description:
        "App references an undocumented process.env key only in a 26th source file beyond maxSourceFiles=24.",
      input: {
        scanId: "60000015-0000-4000-8000-000000000015",
        url: "https://large-repo.example.com",
        repoUrl: "https://github.com/acme/large-src-repo",
        logs: "[2026-12-16T00:05:00Z] INFO Server ready",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
        ".env.example": "PUBLIC_URL=\n",
        ...Object.fromEntries(
          Array.from({ length: 24 }, (_, idx) => [
            `src/file${String(idx + 1).padStart(2, "0")}.ts`,
            `export const n${idx + 1} = ${idx + 1};\n`,
          ])
        ),
        "src/file25_late.ts": "export const lateSecret = process.env.UNDOCUMENTED_25TH_KEY;\n",
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 60 },
      expectedStatus: "healthy",
      expectedRuleIds: [],
      plantedGapReason:
        "RepoConfigCollector caps source inspection at maxSourceFiles=24 to stay within GitHub raw fetch budgets.",
    },
    {
      id: "miss-unstructured-runtime-crash-log",
      name: "Known Gap: Unmatched Runtime Crash Log",
      category: "known_limitation",
      description:
        "Logs contain generic TypeError and ECONNREFUSED socket errors without keywords from the 6 built-in log regexes.",
      input: {
        scanId: "60000013-0000-4000-8000-000000000013",
        url: "https://crash-log.example.com",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: [
          "Uncaught TypeError: Cannot read properties of undefined (reading 'customerId')",
          "Error: connect ECONNREFUSED 10.0.0.5:5432 at TCPConnectWrap.afterConnect",
        ].join("\n"),
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 60 },
      expectedStatus: "healthy",
      expectedRuleIds: [],
      plantedGapReason:
        "LogCollector only flags its 6 deterministic failure regex families; arbitrary stack traces or TCP ECONNREFUSED lines are not matched.",
    },
    {
      id: "miss-http-200-semantic-error",
      name: "Known Gap: Semantic Application Error Behind HTTP 200",
      category: "known_limitation",
      description:
        "HTTP endpoint responds with status 200 and valid TLS even though its JSON/HTML payload semantically reports an error.",
      input: {
        scanId: "60000014-0000-4000-8000-000000000014",
        url: "https://soft-fail.example.com",
        repoUrl: "https://github.com/acme/healthy-saas",
        logs: "[2026-12-16T00:05:00Z] INFO Health OK",
      },
      repoFiles: {
        "package-lock.json": CLEAN_LOCKFILE,
        "package.json": CLEAN_PACKAGE_JSON,
        ".gitignore": CLEAN_GITIGNORE,
      },
      httpSpec: { statusCode: 200, tlsDaysRemaining: 60 },
      expectedStatus: "healthy",
      expectedRuleIds: [],
      plantedGapReason:
        "HttpTlsCollector intentionally inspects status codes and TLS cert dates without downloading or interpreting HTML/JSON bodies.",
    },
  ];
}
