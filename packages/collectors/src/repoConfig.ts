import type { Collector, CollectorInput, CollectorOutput } from "@nightlamp/shared";
import { parseGithubOwnerRepo } from "./dependency.js";
import { createNotCheckedOutput } from "./index.js";

export interface RepoConfigCollectorOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxSourceFiles?: number;
}

const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_MAX_SOURCE_FILES = 24;
const IGNORED_BUILTIN_ENV = new Set([
  "NODE_ENV",
  "PORT",
  "VERCEL",
  "VERCEL_URL",
  "CI",
  "HOME",
  "PATH",
  "MODE",
  "DEV",
  "PROD",
  "SSR",
  "BASE_URL",
]);

async function fetchWithTimeout(
  url: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  headers: Record<string, string> = {}
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      method: "GET",
      headers: {
        "User-Agent": "Nightlamp-Scanner/2.0",
        ...headers,
      },
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

export function isCommittedEnvPath(filePath: string): boolean {
  const base = filePath.split("/").pop() || "";
  if (!base.startsWith(".env")) return false;
  return !/^\.env\.(example|sample|template|defaults?)$/i.test(base);
}

export function isEolNodeVersion(nodeEngine: string): boolean {
  const match = nodeEngine.match(/(\d+)/);
  if (!match) return false;
  const major = Number(match[1]);
  return Number.isFinite(major) && major > 0 && major < 20;
}

export function extractEnvVars(sourceText: string): string[] {
  const found = new Set<string>();
  const regex = /\b(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]*)\b/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(sourceText)) !== null) {
    const name = match[1];
    if (!IGNORED_BUILTIN_ENV.has(name)) {
      found.add(name);
    }
  }
  return Array.from(found);
}

export function extractProcessEnvVars(sourceText: string): string[] {
  return extractEnvVars(sourceText);
}

export function parseEnvExampleKeys(envExampleText: string): Set<string> {
  const keys = new Set<string>();
  for (const line of envExampleText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      keys.add(trimmed.slice(0, eq).trim());
    }
  }
  return keys;
}

export class RepoConfigCollector implements Collector {
  readonly name = "repo_config" as const;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly maxSourceFiles: number;

  constructor(options: RepoConfigCollectorOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxSourceFiles = options.maxSourceFiles ?? DEFAULT_MAX_SOURCE_FILES;
  }

  async collect(input: CollectorInput): Promise<CollectorOutput> {
    if (!input.repoUrl) {
      return createNotCheckedOutput("repo_config", "No repository URL provided.");
    }

    const parsed = parseGithubOwnerRepo(input.repoUrl);
    if (!parsed) {
      return {
        collector: "repo_config",
        status: "error",
        summary: "Repository URL must be a valid github.com/<owner>/<repo> URL.",
        data: { repoUrl: input.repoUrl },
      };
    }

    const repoApiUrl = `https://api.github.com/repos/${parsed.owner}/${parsed.repo}`;
    const repoRes = await fetchWithTimeout(repoApiUrl, this.fetchImpl, this.timeoutMs, {
      Accept: "application/vnd.github+json",
    });

    if (repoRes.status === 404) {
      return createNotCheckedOutput("repo_config", "Repository not found or is private.");
    }

    let defaultBranch = "HEAD";
    let treePaths: string[] = [];

    if (repoRes.ok) {
      const repoJson = (await repoRes.json()) as { default_branch?: string };
      if (typeof repoJson.default_branch === "string" && repoJson.default_branch) {
        defaultBranch = repoJson.default_branch;
      }

      const treeRes = await fetchWithTimeout(
        `${repoApiUrl}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`,
        this.fetchImpl,
        this.timeoutMs,
        { Accept: "application/vnd.github+json" }
      );
      if (treeRes.ok) {
        const treeJson = (await treeRes.json()) as {
          tree?: Array<{ path?: string; type?: string }>;
        };
        treePaths = (treeJson.tree ?? [])
          .filter((item) => item.type === "blob" && typeof item.path === "string")
          .map((item) => item.path as string);
      }
    } else if (repoRes.status !== 403 && repoRes.status !== 429) {
      throw new Error(`GitHub repo metadata lookup failed (HTTP ${repoRes.status}).`);
    }

    const rawBase = `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/${encodeURIComponent(defaultBranch)}`;

    const committedEnvFiles = treePaths.filter((p) => isCommittedEnvPath(p));
    const committedNodeModulesCount = treePaths.filter((p) =>
      /(?:^|\/)node_modules\//.test(p)
    ).length;

    // Fallback check for .env if tree API wasn't available (e.g. GitHub rate-limit 403)
    if (treePaths.length === 0) {
      const rootEnvProbe = await fetchWithTimeout(`${rawBase}/.env`, this.fetchImpl, this.timeoutMs);
      if (rootEnvProbe.ok) {
        committedEnvFiles.push(".env");
      }
    }

    // Check .gitignore
    const gitignoreRes = await fetchWithTimeout(
      `${rawBase}/.gitignore`,
      this.fetchImpl,
      this.timeoutMs
    );
    const hasGitignore = gitignoreRes.ok;
    const gitignoreText = hasGitignore ? await gitignoreRes.text() : "";
    const envIgnoredInGitignore = hasGitignore && /(^|\s)\.env(\s|$)/m.test(gitignoreText);

    // Check package.json engines.node
    let eolNodeEngine: string | null = null;
    const pkgRes = await fetchWithTimeout(`${rawBase}/package.json`, this.fetchImpl, this.timeoutMs);
    if (pkgRes.ok) {
      try {
        const pkgJson = JSON.parse(await pkgRes.text()) as { engines?: { node?: unknown } };
        if (typeof pkgJson.engines?.node === "string" && isEolNodeVersion(pkgJson.engines.node)) {
          eolNodeEngine = pkgJson.engines.node;
        }
      } catch {
        // Ignore malformed package.json here
      }
    }

    // Check process.env usage vs .env.example (if .env.example exists)
    const undocumentedEnvVars: string[] = [];
    const envExamplePath =
      treePaths.find((p) => /(?:^|\/)\.env\.example$/i.test(p)) ?? ".env.example";
    const envExampleRes = await fetchWithTimeout(
      `${rawBase}/${envExamplePath}`,
      this.fetchImpl,
      this.timeoutMs
    );
    if (envExampleRes.ok) {
      const documentedKeys = parseEnvExampleKeys(await envExampleRes.text());
      const sourceFiles = treePaths
        .filter(
          (p) =>
            /\.(?:[cm]?[jt]sx?)$/i.test(p) &&
            !/(?:^|\/)node_modules\//.test(p) &&
            !/(?:^|\/)(?:dist|build|test|tests)\//.test(p)
        )
        .slice(0, this.maxSourceFiles);

      const usedEnvVars = new Set<string>();
      await Promise.all(
        sourceFiles.map(async (filePath) => {
          const res = await fetchWithTimeout(`${rawBase}/${filePath}`, this.fetchImpl, this.timeoutMs);
          if (res.ok) {
            const text = (await res.text()).slice(0, 64 * 1024);
            for (const key of extractEnvVars(text)) {
              usedEnvVars.add(key);
            }
          }
        })
      );

      for (const used of usedEnvVars) {
        if (!documentedKeys.has(used)) {
          undocumentedEnvVars.push(used);
        }
      }
    }

    const issueSignals =
      committedEnvFiles.length +
      (committedNodeModulesCount > 0 ? 1 : 0) +
      (!hasGitignore || !envIgnoredInGitignore ? 1 : 0) +
      (eolNodeEngine ? 1 : 0) +
      (undocumentedEnvVars.length > 0 ? 1 : 0);

    const summary =
      issueSignals > 0
        ? `Inspected ${parsed.owner}/${parsed.repo} (${defaultBranch}); detected ${issueSignals} configuration risk signal(s).`
        : `Inspected ${parsed.owner}/${parsed.repo} (${defaultBranch}); repository configuration checks passed.`;

    return {
      collector: "repo_config",
      status: "checked",
      summary,
      data: {
        repoUrl: input.repoUrl,
        defaultBranch,
        committedEnvFiles,
        committedNodeModulesCount,
        hasGitignore,
        envIgnoredInGitignore,
        eolNodeEngine,
        undocumentedEnvVars: undocumentedEnvVars.sort(),
      },
    };
  }
}
