import type { YarnAudit, Yarn2And3AuditReport, YarnNpmAuditReport } from "audit-types";
import { blue, red, yellow } from "./colors.js";
import { printFailuresReport, type ReportConfig, reportAudit, runProgram } from "./common.js";
import {
  mapAuditCiConfigToAuditCiFullConfig,
  type AuditCiConfig,
  type AuditCiFullConfig,
} from "./config.js";
import Model, { type Summary } from "./model.js";
import {
  MINIMUM_YARN_BERRY_TREE_REPORT_VERSION,
  MINIMUM_YARN_BERRY_VERSION,
  MINIMUM_YARN_CLASSIC_VERSION,
  getYarnVersion,
  yarnAuditSupportsRegistry,
  yarnSupportsAudit,
  yarnSupportsClassicAudit,
  yarnUsesBerryTreeReport,
} from "./yarn-version.js";

function mapTreeDependentsToPaths(moduleName: string, dependents?: readonly string[]): string[] {
  if (!dependents?.length) {
    return [moduleName];
  }
  return [
    ...new Set(
      dependents.map((dependent) => {
        // Split after the package name; references can themselves contain `@`.
        const locator = /^(?<name>(?:@[^/]+\/)?[^@]+)@(?<reference>.+)$/.exec(dependent)?.groups;
        if (locator?.reference === "workspace:.") {
          return moduleName;
        }
        return `${locator?.name ?? dependent}>${moduleName}`;
      }),
    ),
  ];
}

const printJson = (data: unknown) => {
  // `JSON.stringify(undefined)` returns `undefined`, which `console.log` prints
  // verbatim; skip it instead of emitting stray `undefined` lines.
  if (data === undefined) {
    return;
  }
  console.log(JSON.stringify(data, undefined, 2));
};

/**
 * Yarn Berry streams diagnostics as NDJSON `Message` objects interleaved with
 * audit output. `error` messages are handled separately; `info`/`warning`
 * messages carry no audit data. Anything else with an unrecognized shape must
 * not be silently dropped from a security check.
 */
const isBerryMessage = (line: unknown): line is YarnNpmAuditReport.Message => {
  if (typeof line !== "object" || line === null || !("type" in line)) {
    return false;
  }
  const { type } = line;
  return type === "info" || type === "warning" || type === "error";
};

/**
 * Recognized Yarn Berry `metadata` audit report: an object `metadata` value
 * (`{ vulnerabilities, dependencies, ... }`), NOT `undefined`/`null`, NOT an
 * array. A raw bulk-registry package literally named `metadata` produces
 * `{ metadata: [advisory, ...] }` (array-valued); that is not audit metadata
 * and must not suppress the fail-closed check. `error` is handled separately.
 */
const isBerryAdvisories = (line: unknown): line is Yarn2And3AuditReport.Audit => {
  if (typeof line !== "object" || line === null || !("advisories" in line)) {
    return false;
  }
  const advisories = line.advisories;
  return typeof advisories === "object" && advisories !== null && !Array.isArray(advisories);
};

const isBerryMetadata = (line: unknown): boolean => {
  if (typeof line !== "object" || line === null || !("metadata" in line)) {
    return false;
  }
  const metadata = line.metadata;
  return typeof metadata === "object" && metadata !== null && !Array.isArray(metadata);
};

const isClassicAuditAdvisory = (
  data: unknown,
  type: unknown,
): data is YarnAudit.AuditAdvisoryResponse => {
  return type === "auditAdvisory";
};

const isClassicAuditSummary = (data: unknown, type: unknown): data is YarnAudit.AuditMetadata => {
  return type === "auditSummary";
};

type YarnReporter = (summary: Summary, config: ReportConfig) => Summary;

/** Share parsing and reporting between subprocess audits and recorded fixtures. */
function createYarnAuditSession(config: AuditCiFullConfig, yarnVersion: string) {
  const { levels, "report-type": reportType, "output-format": outputFormat } = config;
  const quiet = config._quiet === true;
  let missingLockFile = false;
  const model = new Model(config);

  const isYarnVersionSupported = yarnSupportsAudit(yarnVersion);
  if (!isYarnVersionSupported) {
    throw new Error(
      `Yarn ${yarnVersion} not supported, must be ^${MINIMUM_YARN_CLASSIC_VERSION} or >=${MINIMUM_YARN_BERRY_VERSION}`,
    );
  }
  const isYarnClassic = yarnSupportsClassicAudit(yarnVersion);
  const isYarn4 = yarnUsesBerryTreeReport(yarnVersion);
  const yarnName = isYarnClassic ? `Yarn` : `Yarn Berry`;
  // Yarn 4.0.0 (and most 4.0.0-rc.x) report in shapes this code cannot verify.
  // The generic fail-closed message would not tell the user to upgrade.
  const unexpectedBerryOutput = (detail = "") =>
    new Error(
      `Unexpected Yarn Berry output${detail}; cannot verify audit results.` +
        (!isYarn4 && yarnVersion.startsWith("4.")
          ? ` Yarn ${yarnVersion} does not emit a supported audit report; Yarn 4.0.1 or later is required.`
          : ""),
    );

  function isClassicGuard(
    _response: YarnAudit.AuditResponse | Yarn2And3AuditReport.AuditResponse,
  ): _response is YarnAudit.AuditResponse {
    return isYarnClassic;
  }

  const printHeader = (text: string) => {
    if (!quiet && outputFormat === "text") {
      console.log(blue, text);
    }
  };
  const printReportJson = (data: unknown) => {
    if (!quiet) {
      printJson(data);
    }
  };
  switch (reportType) {
    case "full": {
      printHeader(`${yarnName} audit report JSON:`);
      break;
    }
    case "important": {
      printHeader(`${yarnName} audit report results:`);
      break;
    }
    case "summary": {
      printHeader(`${yarnName} audit report summary:`);
      break;
    }
    case "failures": {
      // Printed after the model filters allowlisted and below-threshold findings.
      break;
    }
    default: {
      reportType satisfies never;
      throw new Error(
        `Invalid report type: ${reportType as string}. Should be \`['important', 'full', 'summary', 'failures']\`.`,
      );
    }
  }

  // Define a function to print based on the report type.
  let printAuditData: any;
  switch (reportType) {
    case "full": {
      printAuditData = (line: unknown) => {
        printReportJson(line);
      };
      break;
    }
    case "important": {
      printAuditData = isYarnClassic
        ? ({ type, data }: any) => {
            if (isClassicAuditAdvisory(data, type)) {
              const severity = data.advisory.severity;
              if (severity !== "info" && levels[severity]) {
                printReportJson(data);
              }
            } else if (isClassicAuditSummary(data, type)) {
              printReportJson(data);
            }
          }
        : ({ metadata }: { metadata: Yarn2And3AuditReport.AuditMetadata }) => {
            printReportJson(metadata);
          };
      break;
    }
    case "summary": {
      printAuditData = isYarnClassic
        ? ({ type, data }: { type: unknown; data: unknown }) => {
            if (isClassicAuditSummary(data, type)) {
              printReportJson(data);
            }
          }
        : ({ metadata }: { metadata: Yarn2And3AuditReport.AuditMetadata }) => {
            printReportJson(metadata);
          };
      break;
    }
    case "failures": {
      printAuditData = () => {};
      break;
    }
    default: {
      reportType satisfies never;
      throw new Error(
        `Invalid report type: ${reportType as string}. Should be \`['important', 'full', 'summary', 'failures']\`.`,
      );
    }
  }

  const treeCounts = { info: 0, low: 0, moderate: 0, high: 0, critical: 0 };
  const isKnownSeverity = (severity: unknown): severity is keyof typeof treeCounts =>
    typeof severity === "string" && Object.hasOwn(treeCounts, severity);
  function outListener(
    line:
      | YarnAudit.AuditResponse
      | Yarn2And3AuditReport.AuditResponse
      | YarnNpmAuditReport.AuditResponse,
  ) {
    try {
      if ("error" in line) {
        throw new Error(line.error.summary);
      }
      if ("type" in line && line.type === "error") {
        throw new Error(line.data);
      }
      if (isYarn4) {
        if (!("children" in line)) {
          if (reportType === "full") {
            printReportJson(line);
          }
          // Only skip recognized Yarn diagnostics; never silently drop output
          // we cannot interpret (e.g. a raw registry response from a Yarn
          // version whose audit format we do not understand).
          if (!isBerryMessage(line)) {
            throw new Error("Unexpected Yarn 4 output; cannot verify audit results.");
          }
          return;
        }
        const { value: moduleName, children } = line;
        // Yarn includes deprecation notices in the same stream as vulnerabilities.
        // Only skip explicitly identified deprecations; missing vulnerability URLs
        // must still produce an error instead of silently passing the audit.
        if (!children.URL && children.ID === `${moduleName} (deprecation)`) {
          if (reportType === "full") {
            printReportJson(line);
          }
          return;
        }
        if (!isKnownSeverity(children.Severity)) {
          throw new Error(
            `Unsupported Yarn 4 severity ${JSON.stringify(children.Severity)} for ${moduleName}; cannot verify audit results.`,
          );
        }
        treeCounts[children.Severity]++;
        if (
          reportType === "full" ||
          (reportType === "important" && children.Severity !== "info" && levels[children.Severity])
        ) {
          printReportJson(line);
        }
        if (
          !children.URL &&
          (children.Severity === "info" || levels[children.Severity]) &&
          !model.allowlist.modules.includes(moduleName)
        ) {
          throw new Error(
            `Cannot identify Yarn advisory for ${moduleName}: ${children.Issue} (missing URL).`,
          );
        }
        model.process({
          id: typeof children.ID === "number" ? children.ID : 0,
          module_name: moduleName,
          title: children.Issue,
          severity: children.Severity,
          url: children.URL ?? "",
          findings: [
            {
              paths: mapTreeDependentsToPaths(moduleName, children.Dependents),
            },
          ],
        });
        return;
      }
      if ("children" in line) {
        throw new Error("Unexpected Yarn advisory tree response.");
      }
      if (isClassicGuard(line)) {
        const { type, data } = line;
        printAuditData(line);

        if (type === "info" && data === "No lockfile found.") {
          missingLockFile = true;
          return;
        }

        if (type !== "auditAdvisory") {
          return;
        }

        model.process(data.advisory);
      } else {
        printAuditData(line);

        // A present-but-invalid `advisories` field must reject BEFORE a valid
        // `metadata`/diagnostic can suppress the fail-closed check; otherwise
        // (e.g. `{ advisories: [advisory], metadata: {...} }`, or array/null)
        // advisories would be silently skipped. `advisories` must be a
        // non-null, non-array `AdvisoryMap`. (`error` was handled above.)
        if ("advisories" in line && !isBerryAdvisories(line)) {
          throw unexpectedBerryOutput(": invalid `advisories`");
        }
        if (isBerryAdvisories(line)) {
          for (const advisory of Object.values<Yarn2And3AuditReport.Advisory>(line.advisories)) {
            model.process(advisory);
          }
        } else if (isBerryMetadata(line)) {
          // Yarn always reports `metadata` alongside `advisories`; metadata
          // alone is a partial/unrecognized stream, not an audit result.
          // (A raw bulk entry for a package literally named `metadata` is
          // array-valued and does not match `isBerryMetadata`.) Package names
          // are keys.
          throw unexpectedBerryOutput(": `metadata` without `advisories`");
        } else if (!isBerryMessage(line) && !("error" in line)) {
          // `error` was already handled above; anything else is a shape we
          // cannot verify.
          throw unexpectedBerryOutput();
        }
      }
    } catch (error) {
      console.error(red, `ERROR: Cannot JSONStream.parse response:`);
      console.error(line);
      throw error;
    }
  }

  const stderrBuffer: any[] = [];
  function errorListener(line: any) {
    stderrBuffer.push(line);

    if (line.type === "error") {
      throw new Error(line.data);
    }
  }
  function finish(reporter: YarnReporter = reportAudit): Summary {
    if (isYarn4 && (reportType === "summary" || reportType === "important")) {
      printReportJson({ vulnerabilities: treeCounts });
    }
    if (missingLockFile && !quiet) {
      console.warn(
        yellow,
        "No yarn.lock file. This does not affect auditing, but it may be a mistake.",
      );
    }

    const summary = model.getSummary((a) => a.github_advisory_id);
    if (reportType === "failures" && !quiet) {
      printFailuresReport(summary, outputFormat, yarnName, model.getFailingAdvisoryIds());
    }
    return reporter(summary, config);
  }
  return { outListener, errorListener, finish };
}

export function reportClassic(
  lines: readonly YarnAudit.AuditResponse[],
  config: AuditCiFullConfig,
  reporter: YarnReporter = reportAudit,
): Summary {
  const session = createYarnAuditSession(config, "1.22.22");
  for (const line of lines) {
    session.outListener(line);
  }
  return session.finish(reporter);
}

export function reportBerry(
  output: Yarn2And3AuditReport.AuditResponse,
  config: AuditCiFullConfig,
  reporter: YarnReporter = reportAudit,
): Summary {
  const session = createYarnAuditSession(config, "2.4.0");
  session.outListener(output);
  return session.finish(reporter);
}

/**
 * Replay a recorded Yarn 4+ NDJSON advisory-tree stream (one JSON object per
 * line) through the same session used for live audits. `version` selects the
 * tree-report code path; it defaults to the minimum supported Yarn 4 version.
 */
export function reportBerryTree(
  lines: readonly unknown[],
  config: AuditCiFullConfig,
  reporter: YarnReporter = reportAudit,
  version = MINIMUM_YARN_BERRY_TREE_REPORT_VERSION,
): Summary {
  const session = createYarnAuditSession(config, version);
  for (const line of lines) {
    session.outListener(line as Parameters<typeof session.outListener>[0]);
  }
  return session.finish(reporter);
}

/** Run a Yarn audit and report its streamed response. */
export async function auditWithFullConfig(
  config: AuditCiFullConfig,
  reporter: YarnReporter = reportAudit,
): Promise<Summary> {
  const {
    registry,
    "skip-dev": skipDevelopmentDependencies,
    _yarn,
    directory,
    "extra-args": extraArguments,
  } = config;
  const yarnExec = _yarn || "yarn";
  const yarnVersion = getYarnVersion(yarnExec, directory);
  const session = createYarnAuditSession(config, yarnVersion);
  const isYarnClassic = yarnSupportsClassicAudit(yarnVersion);
  const options = { cwd: directory };
  const cliArguments = isYarnClassic
    ? ["audit", "--json", ...(skipDevelopmentDependencies ? ["--groups", "dependencies"] : [])]
    : [
        "npm",
        "audit",
        "--recursive",
        "--json",
        "--all",
        ...(skipDevelopmentDependencies ? ["--environment", "production"] : []),
      ];
  if (registry) {
    const auditRegistrySupported = yarnAuditSupportsRegistry(yarnVersion);
    if (auditRegistrySupported) {
      cliArguments.push("--registry", registry);
    } else if (!config._quiet) {
      console.warn(yellow, "Yarn audit does not support the registry flag yet.");
    }
  }
  if (extraArguments) {
    cliArguments.push(...extraArguments);
  }
  await runProgram(yarnExec, cliArguments, options, session.outListener, session.errorListener);
  return session.finish(reporter);
}

/**
 * Run audit-ci with Yarn Classic or Yarn Berry.
 */
export async function audit(config: AuditCiConfig, reporter = reportAudit) {
  const fullConfig = mapAuditCiConfigToAuditCiFullConfig(config);
  return await auditWithFullConfig(fullConfig, reporter);
}
