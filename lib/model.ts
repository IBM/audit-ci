import type { GitHubAdvisoryId, NPMAuditReportV2 } from "audit-types";
import type Allowlist from "./allowlist.js";
import {
  gitHubAdvisoryUrlToAdvisoryKey,
  isGitHubAdvisoryId,
  matchString,
  partition,
} from "./common.js";
import type { AuditCiFullConfig } from "./config.js";
import type { VulnerabilityLevels } from "./map-vulnerability.js";
import type { DeepWriteable } from "./types.js";

const SUPPORTED_SEVERITY_LEVELS = new Set(["critical", "high", "moderate", "low"]);

// Real advisory severities (incl. `info`, which is never a failing level).
export const SUPPORTED_ADVISORY_SEVERITIES = new Set([...SUPPORTED_SEVERITY_LEVELS, "info"]);

// `info` is never a failing severity; `failingSeverities` contains only the
// four real levels. Use `Object.hasOwn` to avoid matching inherited keys.
function isEnabledFailingSeverity(failingSeverities: Record<string, boolean>, severity: string) {
  return Object.hasOwn(failingSeverities, severity) && failingSeverities[severity];
}

const isVia = <T>(via: T | string): via is T => {
  return typeof via !== "string";
};

export interface Summary {
  advisoriesFound: string[];
  failingAdvisoriesFound?: string[];
  failedLevelsFound: ("low" | "moderate" | "high" | "critical")[];
  allowlistedAdvisoriesNotFound: string[];
  allowlistedModulesNotFound: string[];
  allowlistedPathsNotFound: string[];
  allowlistedAdvisoriesFound: GitHubAdvisoryId[];
  allowlistedModulesFound: string[];
  allowlistedPathsFound: string[];
  advisoryPathsFound: string[];
}

interface ProcessedAdvisory {
  id: number;
  github_advisory_id: string;
  severity: "critical" | "high" | "moderate" | "low" | "info";
  module_name: string;
  url: string;
  findings: { paths: string[] }[];
}

interface RawAdvisory extends Omit<ProcessedAdvisory, "github_advisory_id"> {
  github_advisory_id?: string;
  title?: string;
}

// These simplify testing by requiring only the relevant parts of the
// audit report.
interface PartialNPMAuditReportV1Audit {
  advisories: Readonly<Record<string, RawAdvisory>>;
}
interface PartialPNPMAuditReportAudit {
  advisories: Readonly<Record<string, RawAdvisory>>;
}
interface PartialNPMAuditReportV2Audit {
  vulnerabilities: Readonly<
    Record<
      string,
      Pick<NPMAuditReportV2.Advisory, "name" | "isDirect" | "via" | "effects"> &
        Partial<NPMAuditReportV2.Advisory>
    >
  >;
}

class Model {
  failingSeverities: {
    [K in keyof VulnerabilityLevels]: VulnerabilityLevels[K];
  };
  allowlist: Allowlist;
  allowlistedModulesFound: string[];
  allowlistedAdvisoriesFound: GitHubAdvisoryId[];
  allowlistedPathsFound: string[];
  advisoriesFound: ProcessedAdvisory[];
  advisoryPathsFound: string[];
  includeFailingAdvisories: boolean;

  constructor(
    config: Pick<AuditCiFullConfig, "allowlist" | "levels" | "_includeFailingAdvisories">,
  ) {
    const unsupported = Object.keys(config.levels).filter(
      (level) => !SUPPORTED_SEVERITY_LEVELS.has(level),
    );
    if (unsupported.length > 0) {
      throw new Error(`Unsupported severity levels found: ${unsupported.toSorted().join(", ")}`);
    }
    this.failingSeverities = config.levels;

    this.allowlist = config.allowlist;

    this.allowlistedModulesFound = [];
    this.allowlistedAdvisoriesFound = [];
    this.allowlistedPathsFound = [];
    this.advisoriesFound = [];
    this.advisoryPathsFound = [];
    this.includeFailingAdvisories = config._includeFailingAdvisories === true;
  }

  process(advisory: RawAdvisory) {
    const { severity, module_name: moduleName, findings } = advisory;
    if (!SUPPORTED_ADVISORY_SEVERITIES.has(severity)) {
      throw new Error(
        `Unsupported severity ${JSON.stringify(severity)} for advisory ${JSON.stringify(moduleName)}; cannot verify audit results.`,
      );
    }
    // Match allowlist entries below the threshold too, so active entries are
    // recorded as found instead of being reported as stale.
    const isBelowThreshold =
      severity !== "info" && !isEnabledFailingSeverity(this.failingSeverities, severity);

    if (this.allowlist.modules.includes(moduleName)) {
      if (!this.allowlistedModulesFound.includes(moduleName)) {
        this.allowlistedModulesFound.push(moduleName);
      }
      return;
    }

    const githubAdvisoryId = isGitHubAdvisoryId(advisory.github_advisory_id)
      ? advisory.github_advisory_id
      : gitHubAdvisoryUrlToAdvisoryKey(advisory.url);

    if (
      isGitHubAdvisoryId(githubAdvisoryId) &&
      this.allowlist.advisories.includes(githubAdvisoryId)
    ) {
      if (!this.allowlistedAdvisoriesFound.includes(githubAdvisoryId)) {
        this.allowlistedAdvisoriesFound.push(githubAdvisoryId);
      }
      return;
    }

    const allowlistedPathsFoundSet = new Set<string>();

    // Registries can report a finding without paths (e.g. to pnpm 9). Attribute it
    // to the module itself: with no path to check, it would count as allowlisted.
    const flattenedPaths = findings.flatMap(({ paths }) => (paths.length > 0 ? paths : moduleName));
    if (flattenedPaths.length === 0) {
      flattenedPaths.push(moduleName);
    }
    const flattenedAllowlist = flattenedPaths.map((path) => `${githubAdvisoryId}|${path}` as const);
    const { truthy, falsy } = partition(flattenedAllowlist, (path) =>
      this.allowlist.paths.some((allowedPath) => matchString(allowedPath, path)),
    );
    for (const path of truthy) {
      allowlistedPathsFoundSet.add(path);
    }

    // Loops, not `push(...spread)`: a spread overflows the call stack once an
    // advisory has on the order of a hundred thousand paths.
    for (const path of allowlistedPathsFoundSet) {
      this.allowlistedPathsFound.push(path);
    }

    if (isBelowThreshold) {
      return;
    }

    const isAllowListed = falsy.length === 0;
    if (isAllowListed) {
      return;
    }

    this.advisoriesFound.push({ ...advisory, github_advisory_id: githubAdvisoryId });
    for (const path of falsy) {
      this.advisoryPathsFound.push(path);
    }
  }

  load(
    parsedOutput:
      | PartialNPMAuditReportV2Audit
      | PartialNPMAuditReportV1Audit
      | PartialPNPMAuditReportAudit,
  ) {
    /** NPM 6 & PNPM */
    if ("advisories" in parsedOutput && parsedOutput.advisories) {
      for (const advisory of Object.values<
        DeepWriteable<PartialNPMAuditReportV1Audit["advisories"][GitHubAdvisoryId]>
      >(parsedOutput.advisories)) {
        // PNPM paths have a leading `.>`
        // "paths": [
        //  ".>module-name"
        //]
        for (const finding of advisory.findings) {
          finding.paths = finding.paths.map((path) => path.replace(".>", ""));
        }
        this.process(advisory);
      }
      return this.getSummary();
    }

    /** NPM 7+ */
    if ("vulnerabilities" in parsedOutput && parsedOutput.vulnerabilities) {
      const vulnerabilities = parsedOutput.vulnerabilities;
      const advisoryMap = new Map<
        number,
        ProcessedAdvisory & {
          findingsSet: Set<string>;
        }
      >();

      // Reverse dependency graph: a module -> the modules that depend on it.
      // `effects` is the primary source, but npm does not always return it
      // completely or in a stable order. `via` string entries describe the same
      // dependency edge, so union both sources.
      const dependentsByModule = new Map<string, Set<string>>();
      const addDependent = (dependency: string, dependent: string) => {
        // Ignore edges we cannot traverse; audit output is untrusted input.
        if (
          !Object.hasOwn(vulnerabilities, dependency) ||
          !Object.hasOwn(vulnerabilities, dependent)
        ) {
          return;
        }
        let dependents = dependentsByModule.get(dependency);
        if (!dependents) {
          dependents = new Set();
          dependentsByModule.set(dependency, dependents);
        }
        dependents.add(dependent);
      };

      for (const [moduleName, vulnerability] of Object.entries(vulnerabilities)) {
        for (const effect of vulnerability.effects) {
          addDependent(moduleName, effect);
        }
        for (const via of vulnerability.via) {
          if (isVia(via)) {
            const { source, url, name, severity } = via;
            if (!advisoryMap.has(source)) {
              advisoryMap.set(source, {
                id: source,
                github_advisory_id: gitHubAdvisoryUrlToAdvisoryKey(url),
                module_name: name,
                severity,
                url,
                findingsSet: new Set(),
                findings: [],
              });
            }
          } else {
            addDependent(via, moduleName);
          }
        }
      }

      // Collect every dependency path from a top-level package down to `module`.
      // Traversal is bounded by the current branch (not a global visited set) so
      // diamonds such as request -> {request-promise-core, request-promise-native}
      // produce both paths instead of truncating one based on traversal order.
      const pathsTo = (module: string): string[] => {
        const paths = new Set<string>();
        const cutPaths = new Set<string>();
        const walk = (current: string, chain: string[], visited: ReadonlySet<string>) => {
          const dependents = dependentsByModule.get(current);
          const next = [...(dependents ?? [])]
            .filter((dependent) => !visited.has(dependent))
            .toSorted((a, b) => a.localeCompare(b));
          for (const dependent of next) {
            walk(dependent, [...chain, dependent], new Set([...visited, dependent]));
          }
          if (vulnerabilities[current].isDirect || !dependents?.size) {
            // A direct dependency is a root even when other packages also
            // depend on it; a module with no dependents is the top of the tree.
            paths.add(chain.toReversed().join(">"));
          } else if (next.length === 0) {
            // The branch stopped at a module it already walked through, so it
            // never reached the top. This is not a real path.
            cutPaths.add(chain.toReversed().join(">"));
          }
        };
        walk(module, [module], new Set([module]));
        // If a cycle hid every real top, report the cut paths rather than nothing.
        return [...(paths.size ? paths : cutPaths)].sort((a, b) => a.localeCompare(b));
      };

      for (const [moduleName, vulnerability] of Object.entries(vulnerabilities)) {
        if (!vulnerability.via.some(isVia)) {
          continue;
        }
        const paths = pathsTo(moduleName);
        for (const via of vulnerability.via) {
          if (!isVia(via)) {
            continue;
          }
          const advisory = advisoryMap.get(via.source);
          if (!advisory) {
            continue;
          }
          for (const path of paths) {
            advisory.findingsSet.add(path);
          }
        }
      }

      for (const [, advisory] of advisoryMap) {
        advisory.findings = [{ paths: [...advisory.findingsSet].sort() }];
        // @ts-expect-error don't care about findingSet anymore
        delete advisory.findingsSet;
        this.process(advisory);
      }
    }
    return this.getSummary();
  }

  getSummary(advisoryMapper: (advisory: any) => string = (a) => a.github_advisory_id) {
    // Clean up the data structures for more consistent output.
    this.advisoriesFound.sort((a, b) => a.github_advisory_id.localeCompare(b.github_advisory_id));
    this.advisoryPathsFound = [...new Set(this.advisoryPathsFound)].sort((a, b) =>
      a.localeCompare(b),
    );
    this.allowlistedAdvisoriesFound.sort();
    this.allowlistedModulesFound.sort();
    this.allowlistedPathsFound.sort();

    const foundSeverities = new Set<"low" | "moderate" | "high" | "critical">();
    for (const { severity } of this.advisoriesFound) {
      if (severity !== "info") {
        foundSeverities.add(severity);
      }
    }
    const failedLevelsFound = [...foundSeverities].sort();

    const advisoriesFound = [...new Set(this.advisoriesFound.map((a) => advisoryMapper(a)))].sort();

    const allowlistedAdvisoriesNotFound = this.allowlist.advisories
      .filter((id) => !this.allowlistedAdvisoriesFound.includes(id))
      .sort();
    const allowlistedModulesNotFound = this.allowlist.modules
      .filter((id) => !this.allowlistedModulesFound.includes(id))
      .sort();
    const allowlistedPathsNotFound = this.allowlist.paths
      .filter((id) => !this.allowlistedPathsFound.some((foundPath) => matchString(id, foundPath)))
      .sort();

    const summary: Summary = {
      advisoriesFound,
      failedLevelsFound,
      allowlistedAdvisoriesNotFound,
      allowlistedModulesNotFound,
      allowlistedPathsNotFound,
      allowlistedAdvisoriesFound: this.allowlistedAdvisoriesFound,
      allowlistedModulesFound: this.allowlistedModulesFound,
      allowlistedPathsFound: this.allowlistedPathsFound,
      advisoryPathsFound: this.advisoryPathsFound,
    };
    if (this.includeFailingAdvisories) {
      summary.failingAdvisoriesFound = [
        ...new Set(
          this.advisoriesFound
            .filter((advisory) => advisory.severity !== "info")
            .map((advisory) => advisoryMapper(advisory)),
        ),
      ].sort();
    }
    return summary;
  }

  /** Advisory ids that contributed to failing the audit (`info` never fails). */
  getFailingAdvisoryIds(): ReadonlySet<string> {
    return new Set(
      this.advisoriesFound
        .filter((advisory) => advisory.severity !== "info")
        .map((advisory) => advisory.github_advisory_id),
    );
  }
}

export default Model;
