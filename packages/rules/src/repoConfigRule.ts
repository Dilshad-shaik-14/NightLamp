import type { DraftFinding, EvidenceRecord, Rule } from "@nightlamp/shared";

/**
 * Evaluates repository configuration evidence (committed .env files, .gitignore,
 * committed node_modules, EOL Node engines, and undocumented env vars).
 */
export class RepoConfigRule implements Rule {
  readonly id = "repo-config-audit";

  evaluate(evidence: EvidenceRecord[]): DraftFinding[] {
    const repoEvidence = evidence.find((e) => e.collector === "repo_config");
    if (!repoEvidence || repoEvidence.status !== "checked") {
      return [];
    }

    const findings: DraftFinding[] = [];
    const data = repoEvidence.data;

    const committedEnvFiles = Array.isArray(data.committedEnvFiles)
      ? (data.committedEnvFiles as string[])
      : [];
    if (committedEnvFiles.length > 0) {
      findings.push({
        evidenceIds: [repoEvidence.id],
        ruleId: "committed-env-file",
        issueType: "REPO_CONFIG_ISSUE",
        severity: "critical",
        title: `Committed .env file(s) exposed in git (${committedEnvFiles.join(", ")})`,
        templateExplanation: `Secret environment file(s) (${committedEnvFiles.join(", ")}) are tracked in the repository.`,
        templateRemediation: [
          "Revoke and rotate every API key or credential inside the committed .env file immediately.",
          "Untrack the file with `git rm --cached <file>` and ensure `.env` is in `.gitignore`.",
        ],
      });
    }

    if (data.hasGitignore === false || data.envIgnoredInGitignore === false) {
      findings.push({
        evidenceIds: [repoEvidence.id],
        ruleId: "env-not-gitignored",
        issueType: "REPO_CONFIG_ISSUE",
        severity: "warning",
        title: ".env is not ignored in .gitignore",
        templateExplanation:
          data.hasGitignore === false
            ? "No .gitignore file was found at the repository root."
            : "The repository .gitignore does not include `.env`, increasing the risk of accidentally committing secrets.",
        templateRemediation: [
          "Add `.env` and `.env.*` (except `!.env.example`) to `.gitignore` at the repository root.",
        ],
      });
    }

    const committedNodeModulesCount =
      typeof data.committedNodeModulesCount === "number" ? data.committedNodeModulesCount : 0;
    if (committedNodeModulesCount > 0) {
      findings.push({
        evidenceIds: [repoEvidence.id],
        ruleId: "committed-node-modules",
        issueType: "REPO_CONFIG_ISSUE",
        severity: "warning",
        title: `node_modules files committed to git (${committedNodeModulesCount} file(s))`,
        templateExplanation: `Tracking ${committedNodeModulesCount} node_modules file(s) in git bloats the repo and can break cloud builds with partial package copies.`,
        templateRemediation: [
          "Run `git rm -r --cached node_modules` (or the subdirectory containing node_modules) and add `node_modules` to `.gitignore`.",
        ],
      });
    }

    if (typeof data.eolNodeEngine === "string" && data.eolNodeEngine) {
      findings.push({
        evidenceIds: [repoEvidence.id],
        ruleId: "eol-node-engine",
        issueType: "DEPRECATED_DEPENDENCY",
        severity: "warning",
        title: `End-of-life Node.js version configured (${data.eolNodeEngine})`,
        templateExplanation: `package.json specifies Node.js "${data.eolNodeEngine}", which has reached end of life and no longer receives security patches.`,
        templateRemediation: [
          "Upgrade `engines.node` in package.json to an active LTS release (`>=20` or `>=22`).",
        ],
      });
    }

    const undocumentedEnvVars = Array.isArray(data.undocumentedEnvVars)
      ? (data.undocumentedEnvVars as string[])
      : [];
    if (undocumentedEnvVars.length > 0) {
      findings.push({
        evidenceIds: [repoEvidence.id],
        ruleId: "undocumented-env-vars",
        issueType: "REPO_CONFIG_ISSUE",
        severity: "info",
        title: `Undocumented environment variable(s) used in code (${undocumentedEnvVars.join(", ")})`,
        templateExplanation: `Source files reference ${undocumentedEnvVars.join(", ")} via process.env, but these keys are missing from .env.example.`,
        templateRemediation: [
          `Add placeholder entries (without secrets) for ${undocumentedEnvVars.join(", ")} to .env.example.`,
        ],
      });
    }

    return findings;
  }
}
