import type { GitHubAdvisoryId, NPMAuditReportV2 } from "audit-types";
import Allowlist from "./allowlist.js";
import {
  gitHubAdvisoryUrlToAdvisoryId,
  matchString,
  partition,
} from "./common.js";
import type { AuditCiFullConfig } from "./config.js";
import type { VulnerabilityLevels } from "./map-vulnerability.js";
import type { DeepWriteable } from "./types.js";

const SUPPORTED_SEVERITY_LEVELS = new Set([
  "critical",
  "high",
  "moderate",
  "low",
]);

const isVia = <T>(via: T | string): via is T => {
  return typeof via !== "string";
};

export interface Summary {
  advisoriesFound: GitHubAdvisoryId[];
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
  github_advisory_id: GitHubAdvisoryId;
  severity: "critical" | "high" | "moderate" | "low" | "info";
  module_name: string;
  url: `https://github.com/advisories/${GitHubAdvisoryId}`;
  findings: { paths: string[] }[];
}

// These are hre to simplify testing by requiring only the relevant parts of the
// audit report.
interface PartialNPMAuditReportV1Audit {
  advisories: Readonly<Record<GitHubAdvisoryId, ProcessedAdvisory>>;
}
interface PartialPNPMAuditReportAudit {
  advisories: Readonly<Record<GitHubAdvisoryId, ProcessedAdvisory>>;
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
  allowlistedPathsFound: `${GitHubAdvisoryId}|${string}`[];
  advisoriesFound: ProcessedAdvisory[];
  advisoryPathsFound: string[];

  constructor(config: Pick<AuditCiFullConfig, "allowlist" | "levels">) {
    const unsupported = Object.keys(config.levels).filter(
      (level) => !SUPPORTED_SEVERITY_LEVELS.has(level),
    );
    if (unsupported.length > 0) {
      throw new Error(
        `Unsupported severity levels found: ${unsupported.sort().join(", ")}`,
      );
    }
    this.failingSeverities = config.levels;

    this.allowlist = config.allowlist;

    this.allowlistedModulesFound = [];
    this.allowlistedAdvisoriesFound = [];
    this.allowlistedPathsFound = [];
    this.advisoriesFound = [];
    this.advisoryPathsFound = [];
  }

  process(advisory: ProcessedAdvisory) {
    const {
      severity,
      module_name: moduleName,
      github_advisory_id: githubAdvisoryId,
      findings,
    } = advisory;
    if (severity !== "info" && !this.failingSeverities[severity]) {
      return;
    }

    if (this.allowlist.modules.includes(moduleName)) {
      if (!this.allowlistedModulesFound.includes(moduleName)) {
        this.allowlistedModulesFound.push(moduleName);
      }
      return;
    }

    if (this.allowlist.advisories.includes(githubAdvisoryId)) {
      if (!this.allowlistedAdvisoriesFound.includes(githubAdvisoryId)) {
        this.allowlistedAdvisoriesFound.push(githubAdvisoryId);
      }
      return;
    }

    const allowlistedPathsFoundSet = new Set<`${GitHubAdvisoryId}|${string}`>();

    // pnpm 9 and older can report a finding without paths when node_modules
    // is missing. Attribute it to the module itself: with no path to check,
    // it would count as allowlisted.
    const flattenedPaths = findings.flatMap(({ paths }) =>
      paths.length > 0 ? paths : moduleName,
    );
    if (flattenedPaths.length === 0) {
      flattenedPaths.push(moduleName);
    }
    const flattenedAllowlist = flattenedPaths.map(
      (path) => `${githubAdvisoryId}|${path}` as const,
    );
    const { truthy, falsy } = partition(flattenedAllowlist, (path) =>
      this.allowlist.paths.some((allowedPath) =>
        matchString(allowedPath, path),
      ),
    );
    for (const path of truthy) {
      allowlistedPathsFoundSet.add(path);
    }

    // Loops, not `push(...spread)`: a spread overflows the call stack once an
    // advisory has on the order of a hundred thousand paths.
    for (const path of allowlistedPathsFoundSet) {
      this.allowlistedPathsFound.push(path);
    }

    const isAllowListed = falsy.length === 0;
    if (isAllowListed) {
      return;
    }

    this.advisoriesFound.push(advisory);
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
        DeepWriteable<
          | PartialNPMAuditReportV1Audit["advisories"][GitHubAdvisoryId]
          | PartialPNPMAuditReportAudit["advisories"][GitHubAdvisoryId]
        >
      >(parsedOutput.advisories)) {
        advisory.github_advisory_id = gitHubAdvisoryUrlToAdvisoryId(
          advisory.url,
        );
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
          !Object.prototype.hasOwnProperty.call(vulnerabilities, dependency) ||
          !Object.prototype.hasOwnProperty.call(vulnerabilities, dependent)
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

      for (const [moduleName, vulnerability] of Object.entries(
        vulnerabilities,
      )) {
        for (const effect of vulnerability.effects) {
          addDependent(moduleName, effect);
        }
        for (const via of vulnerability.via) {
          if (isVia(via)) {
            const { source, url, name, severity } = via;
            if (!advisoryMap.has(source)) {
              advisoryMap.set(source, {
                id: source,
                github_advisory_id: gitHubAdvisoryUrlToAdvisoryId(url),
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
        const walk = (
          current: string,
          chain: string[],
          visited: ReadonlySet<string>,
        ) => {
          const dependents = dependentsByModule.get(current);
          const next = [...(dependents ?? [])]
            .filter((dependent) => !visited.has(dependent))
            .sort((a, b) => a.localeCompare(b));
          for (const dependent of next) {
            walk(
              dependent,
              [...chain, dependent],
              new Set([...visited, dependent]),
            );
          }
          if (vulnerabilities[current].isDirect || !dependents?.size) {
            // A direct dependency is a root even when other packages also
            // depend on it; a module with no dependents is the top of the tree.
            paths.add([...chain].reverse().join(">"));
          } else if (next.length === 0) {
            // The branch stopped at a module it already walked through, so it
            // never reached the top. This is not a real path.
            cutPaths.add([...chain].reverse().join(">"));
          }
        };
        walk(module, [module], new Set([module]));
        // If a cycle hid every real top, report the cut paths rather than nothing.
        return [...(paths.size > 0 ? paths : cutPaths)].sort((a, b) =>
          a.localeCompare(b),
        );
      };

      for (const [moduleName, vulnerability] of Object.entries(
        vulnerabilities,
      )) {
        // Widen the union of `string[] | Via[]` so `isVia` can be used as a
        // predicate.
        const vias: (string | NPMAuditReportV2.Via)[] = vulnerability.via;
        if (!vias.some((via) => isVia(via))) {
          continue;
        }
        const paths = pathsTo(moduleName);
        for (const via of vias) {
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

  getSummary(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    advisoryMapper: (advisory: any) => GitHubAdvisoryId = (a) =>
      a.github_advisory_id,
  ) {
    // Clean up the data structures for more consistent output.
    this.advisoriesFound.sort();
    this.advisoryPathsFound = [...new Set(this.advisoryPathsFound)].sort();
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

    const advisoriesFound = [
      ...new Set(this.advisoriesFound.map((a) => advisoryMapper(a))),
    ].sort();

    const allowlistedAdvisoriesNotFound = this.allowlist.advisories
      .filter((id) => !this.allowlistedAdvisoriesFound.includes(id))
      .sort();
    const allowlistedModulesNotFound = this.allowlist.modules
      .filter((id) => !this.allowlistedModulesFound.includes(id))
      .sort();
    const allowlistedPathsNotFound = this.allowlist.paths
      .filter(
        (id) =>
          !this.allowlistedPathsFound.some((foundPath) =>
            matchString(id, foundPath),
          ),
      )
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
    return summary;
  }
}

export default Model;
