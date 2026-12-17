# Nightlamp v2

> **Evidence-backed health diagnostics for small web apps.**

Nightlamp v2 runs deterministic checks against a target URL, public GitHub repository, and pasted application logs, stores every piece of evidence in PostgreSQL, and optionally uses Gemini to turn verified findings into plain-English explanations and remediation steps.

Three rules govern every scan:

1. **Every finding links to stored evidence.** No claim is generated without a matching evidence row.
2. **Unchecked checks never read as healthy.** Skipped or blocked inputs are marked `"not_checked"` or `"error"`, producing `"incomplete"` rather than `"healthy"`.
3. **AI is optional.** Deterministic rules assign severity and status; scans complete with template explanations when `GEMINI_API_KEY` is absent or Gemini fails.

---

## Architecture

```text
apps/web (React + Vite)
   │  POST /api/v2/scans, GET /api/v2/scans, SSE /api/v2/scans/:id/events
   ▼
apps/api (Node + Express) ──► PostgreSQL (scans, evidence, findings + pg-boss queue)
                                    ▲
                                    │ dequeues scan.run
apps/worker (background worker) ────┘
   ├── @nightlamp/collectors (dependencies/OSV, HTTP/TLS + SSRF guard, redacted logs, repo config)
   ├── @nightlamp/rules      (deterministic rule evaluation + severity)
   └── @nightlamp/explainer  (redacted per-finding Gemini explanation + template fallback)
```

### Workspace Layout

```text
NightLamp/
├── apps/
│   ├── api/                 # Express REST + SSE API, CORS, rate limit, Vercel service handler
│   ├── web/                 # React 19 + Vite UI
│   └── worker/              # pg-boss background worker + planted-fault accuracy benchmark
├── packages/
│   ├── collectors/          # OSV lockfile scanner, SSRF-safe HTTP/TLS probe, log & repo scanners
│   ├── db/                  # SQL migrations, ScanRepository, pg-boss client
│   ├── explainer/           # Per-finding Gemini 3 explainer with redaction & Zod validation
│   ├── rules/               # Deterministic rules engine
│   └── shared/              # Shared Zod schemas and TypeScript contracts
├── docs/
│   └── accuracy-report.md   # Measured catch-and-miss report from benchmark fixtures
├── vercel.json              # Vercel multi-service config (api + web) for Nightlamp v2
└── backend/                 # Legacy v1 Express server (retained locally; not deployed)
```

---

## What Nightlamp v2 Catches & Misses

Nightlamp v2 includes a 15-scenario planted-fault benchmark (`npm run benchmark`) verified in CI. Full details live in [docs/accuracy-report.md](docs/accuracy-report.md).

**Measured benchmark results (deterministic pipeline, AI off):**

- **Supported fault scenarios passed:** `10 / 10`
- **Supported planted fault rules caught:** `20 / 20 (100.0%)`
- **Healthy baseline false positives:** `0 / 1 (0.0%)`
- **Known limitations confirmed missed:** `4 / 4`
- **Every finding linked to evidence:** `Yes`

### What It Catches

- **Dependencies & runtime (`osv-vulnerable-dependency`, `missing-lockfile`, `eol-node-engine`):** Known OSV vulnerabilities from root or nested monorepo `package-lock.json` files (up to 4 manifests, with `package.json` fallback) and end-of-life Node versions (`< 20`) in `engines.node`.
- **Repository hygiene (`committed-env-file`, `env-not-gitignored`, `committed-node-modules`, `undocumented-env-vars`):** Committed `.env*` files, missing `.gitignore` `.env` rule, tracked `node_modules/`, and `process.env.<KEY>` / `import.meta.env.<KEY>` references missing from `.env.example` (across up to 24 source files).
- **HTTP & TLS (`http-5xx-error`, `http-4xx-error`, `http-rate-limited`, `http-unreachable`, `tls-expired`, `tls-expiring-soon`):** SSRF-safe HTTP probes (private/loopback/metadata IPs blocked across DNS and redirects) plus real TLS certificate expiry (`<= 30` days warning, `<= 0` days critical).
- **Redacted log signals (`BROKEN_WEBHOOK`, `EXPIRED_TOKEN`, `SCHEMA_DRIFT`, `RATE_LIMIT_FAILURE`, `SILENT_API_FAILURE`, `DEPRECATED_DEPENDENCY`):** Redacts bearer tokens, JWTs, API keys, connection strings, and emails before matching failure patterns and sending context to Gemini.

### Current Limitations (Documented Misses)

- Audits npm `package-lock.json` / `package.json` only (up to 4 manifests) — non-npm ecosystems (e.g., `requirements.txt`) are missed.
- Repository env usage inspects up to 24 source files — undocumented env keys only referenced in files beyond that cap are missed.
- Log analysis matches 6 deterministic regex families — arbitrary stack traces or generic socket errors (`ECONNREFUSED`) are not matched.
- HTTP probes inspect status codes and TLS metadata only — semantic errors returned inside `200 OK` JSON or HTML bodies are not parsed.
- Public GitHub repositories only; unauthenticated GitHub API requests are subject to GitHub's hourly IP rate limit.

---

## Local Setup

### Prerequisites

- **Node.js 24+**
- **PostgreSQL 16+** (local Postgres or [Neon](https://neon.tech))
- **Optional:** Gemini API key from [Google AI Studio](https://aistudio.google.com)

### 1. Install dependencies & configure `.env`

```bash
npm ci
```

Create `.env` at the repository root (see [.env.example](.env.example); never commit `.env`):

```env
DATABASE_URL=postgres://user:password@localhost:5432/nightlamp
PORT=5001
ALLOWED_ORIGINS=http://localhost:5173
RATE_LIMIT_MAX=20
# Optional — HMAC key for PostgreSQL rate-limit IP hashing (derived from DATABASE_URL if omitted)
RATE_LIMIT_SECRET=
TRUST_PROXY=false
# Optional — omit to run scans with deterministic template explanations only
GEMINI_API_KEY=
```

### 2. Run database migrations & build

```bash
npm run migrate --workspace=@nightlamp/db
npm run build
```

### 3. Start API, worker, and frontend

Run these in three terminals from the repo root:

```bash
# Terminal 1 — REST & SSE API (http://localhost:5001)
npm start --workspace=@nightlamp/api

# Terminal 2 — Background scan worker (pg-boss consumer)
npm start --workspace=@nightlamp/worker

# Terminal 3 — Vite dev server (http://localhost:5173)
npm run dev --workspace=@nightlamp/web
```

Open `http://localhost:5173`. Vite proxies `/api/v2/*` to `http://localhost:5001`.

### 4. Verify tests, lint, typecheck & benchmark

```bash
npm run typecheck
npm run lint
npm test
npm run benchmark
```

---

## API Reference (`v2`)

- `GET /api/v2/health` — Returns `{ status: "ok", version: "2.0.0", databaseConfigured: boolean }`
- `POST /api/v2/scans/validate` — Validates `{ url, repoUrl, logs }` with `CreateScanInputSchema` (returns redacted preview values)
- `POST /api/v2/scans` — PostgreSQL-backed rate-limited scan submission keyed by HMAC-SHA256 hashed IP (`202 Accepted` with `{ scanId, status: "queued" }`); redacts log secrets and URL credentials/tokens before saving
- `GET /api/v2/scans/:id` — Returns full `ScanReport` (`scan`, `evidence`, `findings`); automatically marks `queued`/`running` scans stuck beyond `120s` as `failed` without overwriting terminal states
- `GET /api/v2/scans/:id/events` — Server-Sent Events (`event: progress`) stream of scan stage transitions

---

## Explainer Models

When `GEMINI_API_KEY` is configured on the worker, `@nightlamp/explainer` sends redacted per-finding summaries with structured JSON schema validation across this fixed allow-list before falling back to template text:

- `gemini-3.6-flash` (`MINIMAL` thinking)
- `gemini-3.5-flash-lite` (`MINIMAL` thinking)
- `gemini-3.8-flash` (`LOW` thinking)

---

## Environment Variables

| Variable | Process | Required | Description |
| --- | --- | --- | --- |
| `DATABASE_URL` | API, Worker, DB migrate | Yes | PostgreSQL / Neon connection string (kept untracked in `.env` or host secrets) |
| `GEMINI_API_KEY` | Worker / Vercel API | No | Google AI Studio key; when omitted, findings use deterministic templates |
| `INLINE_SCAN_WORKER` | API | No | Set automatically when `VERCEL` is present to run scans via `waitUntil`; set `false` to require external `apps/worker` (`pg-boss`) |
| `PORT` | API | No | HTTP port for local API server (Default: `5001`) |
| `ALLOWED_ORIGINS` | API | No | Comma-separated CORS allow-list (Default: `http://localhost:5173`; Vercel deployment & same-origin URLs are added automatically when `VERCEL` is set) |
| `RATE_LIMIT_MAX` | API | No | Max `POST /api/v2/scans` requests per 15-minute IP window (Default: `20`) |
| `RATE_LIMIT_SECRET` | API | No | Secret key for HMAC-SHA256 IP hashing in PostgreSQL `rate_limits` (derived from `DATABASE_URL` when omitted) |
| `TRUST_PROXY` | API | No | Proxy hop count (`1` automatically on Vercel, `false` locally) |

---

## Deployment Architecture (All-in-One on Vercel + Neon)

1. **Database ([Neon](https://neon.tech)):** Provision a Neon PostgreSQL database and run `DATABASE_URL=... npm run migrate --workspace=@nightlamp/db`.
2. **Web + API + Inline Scan Execution ([Vercel Services](https://vercel.com/docs/services)):** Connect the repository root on Vercel (`Root Directory: ./`). [vercel.json](vercel.json) defines two public services (`web` at `apps/web` for `/(.*)`, and `api` at `apps/api` for `/api/(.*)` with `maxDuration: 60`). Add `DATABASE_URL` (and optional `GEMINI_API_KEY`) in Vercel Project Environment Variables. On Vercel, `POST /api/v2/scans` triggers `processScanJob` in the background using `@vercel/functions` `waitUntil()`, and the frontend automatically falls back to polling if the SSE connection closes early.
3. **Optional Dedicated Worker (`apps/worker`):** For long-running queues or automatic `pg-boss` retries outside serverless, set `INLINE_SCAN_WORKER=false` on the API and run `npm start --workspace=@nightlamp/worker` on Render, Railway, or Fly.io against the same Neon `DATABASE_URL`.

---

## Credits & License

- UI landing animations (`Shuffle` and `LineWaves` in `apps/web/src/`) are adapted from [React Bits](https://reactbits.dev) components (`gsap` + `ogl`). Check upstream React Bits component licensing before redistributing animation assets separately.
- Application source code in this repository is licensed under the MIT License.
