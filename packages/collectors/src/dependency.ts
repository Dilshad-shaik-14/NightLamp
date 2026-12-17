import type { Collector, CollectorInput, CollectorOutput } from "@nightlamp/shared";
import { createNotCheckedOutput } from "./index.js";

export interface LockedPackage {
  name: string;
  version: string;
}

export interface PackageVulnerability {
  packageName: string;
  installedVersion: string;
  id: string;
  aliases: string[];
  severity: string;
  summary: string;
  fixedVersion: string | null;
}

export interface DependencyCollectorOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxLockfileBytes?: number;
  maxVulnDetails?: number;
}

const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_MAX_LOCKFILE_BYTES = 5 * 1024 * 1024;
const DEFAULT_MAX_VULN_DETAILS = 25;
const MAX_NESTED_MANIFESTS = 4;
const OSV_BATCH_SIZE = 500;

function mergeUniquePackages(lists: LockedPackage[][]): LockedPackage[] {
  const merged = new Map<string, LockedPackage>();
  for (const list of lists) {
    for (const pkg of list) {
      const key = `${pkg.name}@${pkg.version}`;
      if (!merged.has(key)) {
        merged.set(key, pkg);
      }
    }
  }
  return Array.from(merged.values());
}

function sortPathsShallowestFirst(paths: string[]): string[] {
  return [...paths].sort((a, b) => {
    const depthDiff = a.split("/").length - b.split("/").length;
    return depthDiff !== 0 ? depthDiff : a.localeCompare(b);
  });
}

async function discoverGithubRepoManifests(
  owner: string,
  repo: string,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<{ defaultBranch: string; treePaths: string[] }> {
  const repoApiUrl = `https://api.github.com/repos/${owner}/${repo}`;
  try {
    const repoRes = await fetchWithTimeout(
      repoApiUrl,
      { method: "GET", headers: { Accept: "application/vnd.github+json" } },
      fetchImpl,
      timeoutMs
    );
    if (!repoRes.ok) {
      return { defaultBranch: "HEAD", treePaths: [] };
    }
    const repoJson = (await repoRes.json()) as { default_branch?: string };
    const defaultBranch =
      typeof repoJson.default_branch === "string" && repoJson.default_branch
        ? repoJson.default_branch
        : "HEAD";

    const treeRes = await fetchWithTimeout(
      `${repoApiUrl}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`,
      { method: "GET", headers: { Accept: "application/vnd.github+json" } },
      fetchImpl,
      timeoutMs
    );
    if (!treeRes.ok) {
      return { defaultBranch, treePaths: [] };
    }
    const treeJson = (await treeRes.json()) as {
      tree?: Array<{ path?: string; type?: string }>;
    };
    const treePaths = (treeJson.tree ?? [])
      .filter((item) => item.type === "blob" && typeof item.path === "string")
      .map((item) => item.path as string);
    return { defaultBranch, treePaths };
  } catch {
    return { defaultBranch: "HEAD", treePaths: [] };
  }
}

export function parseGithubOwnerRepo(repoUrl: string): { owner: string; repo: string } | null {
  let parsed: URL;
  try {
    parsed = new URL(repoUrl.trim());
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  const host = parsed.hostname.toLowerCase();
  if (host !== "github.com" && host !== "www.github.com") return null;

  const segments = parsed.pathname.split("/").filter(Boolean);
  if (segments.length < 2) return null;

  const owner = segments[0];
  const repo = segments[1].replace(/\.git$/i, "");
  const slugPattern = /^[A-Za-z0-9_.-]+$/;
  if (
    !slugPattern.test(owner) ||
    !slugPattern.test(repo) ||
    owner === "." ||
    owner === ".." ||
    repo === "." ||
    repo === ".."
  ) {
    return null;
  }
  return { owner, repo };
}

/**
 * Parse npm package-lock.json (v1, v2, or v3) into a deduplicated list of { name, version }.
 */
export function parsePackageLock(rawJson: string): LockedPackage[] {
  const doc = JSON.parse(rawJson) as Record<string, unknown>;
  const seen = new Map<string, LockedPackage>();

  const addPkg = (name: string, version: unknown) => {
    if (!name || typeof version !== "string" || !version.trim()) return;
    // Skip file:/git:/link: specifiers that are not registry semver versions
    if (/^(?:file|link|git|git\+https?|github):/i.test(version)) return;
    const key = `${name}@${version}`;
    if (!seen.has(key)) {
      seen.set(key, { name, version });
    }
  };

  // Lockfile v2 / v3: flat "packages" map keyed by "node_modules/..."
  if (doc.packages && typeof doc.packages === "object" && !Array.isArray(doc.packages)) {
    const packages = doc.packages as Record<string, Record<string, unknown>>;
    for (const [pkgPath, entry] of Object.entries(packages)) {
      if (!pkgPath || !entry || typeof entry !== "object" || entry.link === true) continue;
      const marker = "node_modules/";
      const idx = pkgPath.lastIndexOf(marker);
      if (idx === -1) continue;
      const name = pkgPath.slice(idx + marker.length);
      addPkg(name, entry.version);
    }
  }

  // Lockfile v1 fallback: nested "dependencies" tree
  if (seen.size === 0 && doc.dependencies && typeof doc.dependencies === "object") {
    const walkV1 = (deps: Record<string, unknown>) => {
      for (const [name, rawEntry] of Object.entries(deps)) {
        if (!rawEntry || typeof rawEntry !== "object") continue;
        const entry = rawEntry as Record<string, unknown>;
        addPkg(name, entry.version);
        if (entry.dependencies && typeof entry.dependencies === "object") {
          walkV1(entry.dependencies as Record<string, unknown>);
        }
      }
    };
    walkV1(doc.dependencies as Record<string, unknown>);
  }

  return Array.from(seen.values());
}

/**
 * Extract exact pinned versions from package.json as a fallback when no lockfile exists.
 */
export function parsePinnedPackageJson(rawJson: string): LockedPackage[] {
  const doc = JSON.parse(rawJson) as Record<string, unknown>;
  const result: LockedPackage[] = [];
  const seen = new Set<string>();

  for (const section of ["dependencies", "devDependencies"]) {
    const deps = doc[section];
    if (!deps || typeof deps !== "object" || Array.isArray(deps)) continue;
    for (const [name, rawRange] of Object.entries(deps as Record<string, unknown>)) {
      if (typeof rawRange !== "string") continue;
      const clean = rawRange.trim().replace(/^[~^]/, "");
      if (/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(clean)) {
        const key = `${name}@${clean}`;
        if (!seen.has(key)) {
          seen.add(key);
          result.push({ name, version: clean });
        }
      }
    }
  }
  return result;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function readLimitedText(res: Response, maxBytes: number): Promise<string> {
  const text = await res.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) {
    throw new Error(`File exceeded maximum allowed size of ${maxBytes} bytes.`);
  }
  return text;
}

function extractSeverityAndFix(
  vulnDoc: Record<string, unknown>,
  packageName: string
): { severity: string; fixedVersion: string | null } {
  const dbSpecific = vulnDoc.database_specific as Record<string, unknown> | undefined;
  let severity = typeof dbSpecific?.severity === "string" ? dbSpecific.severity.toUpperCase() : "";

  if (!severity && Array.isArray(vulnDoc.severity)) {
    const first = vulnDoc.severity[0] as Record<string, unknown> | undefined;
    if (first && typeof first.score === "string") {
      severity = first.type === "CVSS_V3" ? `CVSS (${first.score})` : first.score;
    }
  }
  if (!severity) severity = "UNKNOWN";

  let fixedVersion: string | null = null;
  if (Array.isArray(vulnDoc.affected)) {
    for (const affected of vulnDoc.affected) {
      if (!affected || typeof affected !== "object") continue;
      const aff = affected as Record<string, unknown>;
      const pkg = aff.package as Record<string, unknown> | undefined;
      if (pkg?.name && pkg.name !== packageName) continue;
      if (!Array.isArray(aff.ranges)) continue;
      for (const range of aff.ranges) {
        if (!range || typeof range !== "object") continue;
        const events = (range as Record<string, unknown>).events;
        if (!Array.isArray(events)) continue;
        for (const ev of events) {
          if (ev && typeof ev === "object" && typeof (ev as Record<string, unknown>).fixed === "string") {
            fixedVersion = (ev as Record<string, unknown>).fixed as string;
            break;
          }
        }
        if (fixedVersion) break;
      }
      if (fixedVersion) break;
    }
  }

  return { severity, fixedVersion };
}

export class DependencyCollector implements Collector {
  readonly name = "dependency" as const;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly maxLockfileBytes: number;
  private readonly maxVulnDetails: number;

  constructor(options: DependencyCollectorOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxLockfileBytes = options.maxLockfileBytes ?? DEFAULT_MAX_LOCKFILE_BYTES;
    this.maxVulnDetails = options.maxVulnDetails ?? DEFAULT_MAX_VULN_DETAILS;
  }

  async collect(input: CollectorInput): Promise<CollectorOutput> {
    if (!input.repoUrl) {
      return createNotCheckedOutput("dependency", "No repository URL provided.");
    }

    const parsedRepo = parseGithubOwnerRepo(input.repoUrl);
    if (!parsedRepo) {
      return {
        collector: "dependency",
        status: "error",
        summary: "Repository URL must be a valid github.com/<owner>/<repo> URL.",
        data: { repoUrl: input.repoUrl },
      };
    }

    const baseRaw = `https://raw.githubusercontent.com/${parsedRepo.owner}/${parsedRepo.repo}/HEAD`;
    let source: "package-lock.json" | "package.json" = "package-lock.json";
    let sourceFiles: string[] = [];
    let packages: LockedPackage[];

    const lockRes = await fetchWithTimeout(
      `${baseRaw}/package-lock.json`,
      { method: "GET" },
      this.fetchImpl,
      this.timeoutMs
    );

    if (lockRes.ok) {
      const text = await readLimitedText(lockRes, this.maxLockfileBytes);
      packages = parsePackageLock(text);
      sourceFiles = ["package-lock.json"];
    } else if (lockRes.status === 404) {
      const { defaultBranch, treePaths } = await discoverGithubRepoManifests(
        parsedRepo.owner,
        parsedRepo.repo,
        this.fetchImpl,
        this.timeoutMs
      );
      const branchRaw = `https://raw.githubusercontent.com/${parsedRepo.owner}/${parsedRepo.repo}/${encodeURIComponent(defaultBranch)}`;

      const nestedLockPaths = sortPathsShallowestFirst(
        treePaths.filter(
          (p) => /(?:^|\/)package-lock\.json$/i.test(p) && !/(?:^|\/)node_modules\//.test(p)
        )
      ).slice(0, MAX_NESTED_MANIFESTS);

      if (nestedLockPaths.length > 0) {
        const parsedLists: LockedPackage[][] = [];
        for (const lockPath of nestedLockPaths) {
          const nestedRes = await fetchWithTimeout(
            `${branchRaw}/${lockPath}`,
            { method: "GET" },
            this.fetchImpl,
            this.timeoutMs
          );
          if (nestedRes.ok) {
            const text = await readLimitedText(nestedRes, this.maxLockfileBytes);
            parsedLists.push(parsePackageLock(text));
            sourceFiles.push(lockPath);
          }
        }
        packages = mergeUniquePackages(parsedLists);
      } else {
        const nestedPkgPaths = sortPathsShallowestFirst(
          treePaths.filter(
            (p) => /(?:^|\/)package\.json$/i.test(p) && !/(?:^|\/)node_modules\//.test(p)
          )
        ).slice(0, MAX_NESTED_MANIFESTS);
        const candidatePkgPaths = nestedPkgPaths.length > 0 ? nestedPkgPaths : ["package.json"];
        source = "package.json";
        const parsedLists: LockedPackage[][] = [];
        let sawNon404Failure: number | null = null;

        for (const pkgPath of candidatePkgPaths) {
          const rawUrl = `${pkgPath === "package.json" && treePaths.length === 0 ? baseRaw : branchRaw}/${pkgPath}`;
          const pkgRes = await fetchWithTimeout(
            rawUrl,
            { method: "GET" },
            this.fetchImpl,
            this.timeoutMs
          );
          if (pkgRes.ok) {
            const text = await readLimitedText(pkgRes, this.maxLockfileBytes);
            parsedLists.push(parsePinnedPackageJson(text));
            sourceFiles.push(pkgPath);
          } else if (pkgRes.status !== 404) {
            sawNon404Failure = pkgRes.status;
          }
        }

        if (sourceFiles.length === 0) {
          if (sawNon404Failure !== null) {
            throw new Error(`Failed to fetch package.json (HTTP ${sawNon404Failure}).`);
          }
          return createNotCheckedOutput(
            "dependency",
            "No package-lock.json or package.json found in repository."
          );
        }
        packages = mergeUniquePackages(parsedLists);
      }
    } else {
      throw new Error(`Failed to fetch package-lock.json (HTTP ${lockRes.status}).`);
    }

    if (packages.length === 0) {
      return createNotCheckedOutput(
        "dependency",
        `Found ${source}, but no resolved npm package versions could be extracted.`
      );
    }

    const matchedPairs: Array<{ pkg: LockedPackage; vulnId: string }> = [];
    for (let i = 0; i < packages.length; i += OSV_BATCH_SIZE) {
      const chunk = packages.slice(i, i + OSV_BATCH_SIZE);
      const batchRes = await fetchWithTimeout(
        "https://api.osv.dev/v1/querybatch",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            queries: chunk.map((pkg) => ({
              package: { name: pkg.name, ecosystem: "npm" },
              version: pkg.version,
            })),
          }),
        },
        this.fetchImpl,
        this.timeoutMs
      );

      if (!batchRes.ok) {
        throw new Error(`OSV querybatch failed with HTTP ${batchRes.status}.`);
      }

      const batchBody = (await batchRes.json()) as {
        results?: Array<{ vulns?: Array<{ id?: string }> }>;
      };
      const results = batchBody.results ?? [];
      for (let j = 0; j < chunk.length; j += 1) {
        const vulns = results[j]?.vulns ?? [];
        for (const vuln of vulns) {
          if (vuln.id) {
            matchedPairs.push({ pkg: chunk[j], vulnId: vuln.id });
          }
        }
      }
    }

    const uniqueVulnIds = Array.from(new Set(matchedPairs.map((m) => m.vulnId))).slice(
      0,
      this.maxVulnDetails
    );
    const vulnDetailMap = new Map<string, Record<string, unknown>>();

    await Promise.all(
      uniqueVulnIds.map(async (id) => {
        const res = await fetchWithTimeout(
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
          { method: "GET" },
          this.fetchImpl,
          this.timeoutMs
        );
        if (res.ok) {
          vulnDetailMap.set(id, (await res.json()) as Record<string, unknown>);
        }
      })
    );

    const vulnerabilities: PackageVulnerability[] = matchedPairs.map(({ pkg, vulnId }) => {
      const detail = vulnDetailMap.get(vulnId) ?? {};
      const { severity, fixedVersion } = extractSeverityAndFix(detail, pkg.name);
      const aliases = Array.isArray(detail.aliases)
        ? detail.aliases.filter((a): a is string => typeof a === "string")
        : [];
      const summary =
        typeof detail.summary === "string" && detail.summary.trim()
          ? detail.summary.trim()
          : `Known vulnerability ${vulnId} affects ${pkg.name}@${pkg.version}.`;

      return {
        packageName: pkg.name,
        installedVersion: pkg.version,
        id: vulnId,
        aliases,
        severity,
        summary,
        fixedVersion,
      };
    });

    const uniqueVulnerablePackages = new Set(
      vulnerabilities.map((v) => `${v.packageName}@${v.installedVersion}`)
    ).size;

    const sourceSummary =
      sourceFiles.length === 1 && sourceFiles[0] === source
        ? source
        : `${source} (${sourceFiles.join(", ")})`;

    const summary =
      vulnerabilities.length > 0
        ? `Scanned ${packages.length} packages from ${sourceSummary}; found ${uniqueVulnerablePackages} vulnerable package(s) across ${vulnerabilities.length} advisory match(es).`
        : `Scanned ${packages.length} packages from ${sourceSummary}; no known OSV vulnerabilities found.`;

    return {
      collector: "dependency",
      status: "checked",
      summary,
      data: {
        repoUrl: input.repoUrl,
        source,
        sourceFiles,
        scannedPackageCount: packages.length,
        vulnerabilities,
      },
    };
  }
}
