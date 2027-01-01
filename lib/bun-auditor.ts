import { blue } from "./colors.js";
import {
  gitHubAdvisoryUrlToAdvisoryKey,
  printClassifiedReport,
  printFailuresReport,
  type ReportConfig,
  reportAudit,
  runProgram,
} from "./common.js";
import {
  type AuditCiConfig,
  type AuditCiFullConfig,
  mapAuditCiConfigToAuditCiFullConfig,
  type ReportType,
} from "./config.js";
import Model, { type Summary } from "./model.js";

interface BunAdvisory {
  id: number;
  url: string;
  title: string;
  severity: "critical" | "high" | "moderate" | "low" | "info";
  vulnerable_versions: string;
  cwe?: string[];
  cvss?: { score: number; vectorString: string | null };
}

/**
 * `bun audit --json` prints the raw registry response, an object keyed by
 * vulnerable module name. It reports no dependency paths.
 */
export type BunAuditReport = Record<string, BunAdvisory[]>;

/**
 * Bun prints a warning containing this phrase (with the registry status) to
 * stderr when a scoped registry cannot answer the audit request, omits those
 * packages from the `--json` report, and still exits 0.
 */
export const BUN_SKIPPED_REGISTRY_WARNING = "did not answer the audit request";

async function runBunAudit(config: AuditCiFullConfig): Promise<BunAuditReport> {
  const {
    directory,
    registry,
    _bun,
    "skip-dev": skipDevelopmentDependencies,
    "extra-args": extraArguments,
  } = config;
  const bunExec = _bun || "bun";

  const stdoutBuffer: BunAuditReport = {};
  function outListener(data: BunAuditReport) {
    Object.assign(stdoutBuffer, data);
  }

  // `runProgram` routes stdout diagnostics (`ENOTFOUND` / `statusCode` 404
  // JSON) to its stderr listener; any of them means the audit did not produce
  // results.
  const stderrBuffer: unknown[] = [];
  function errorListener(line: unknown) {
    stderrBuffer.push(line);
  }

  // Raw stderr needs its own listener: Bun writes package-skip warnings there
  // and still exits 0.
  const rawStderrBuffer: string[] = [];
  function rawStderrListener(chunk: string) {
    rawStderrBuffer.push(chunk);
  }

  const cliArguments = ["audit", "--json"];
  if (registry) {
    cliArguments.push("--registry", registry);
  }
  if (skipDevelopmentDependencies) {
    cliArguments.push("--production");
  }
  if (extraArguments) {
    cliArguments.push(...extraArguments);
  }
  const options = { cwd: directory };
  await runProgram(bunExec, cliArguments, options, outListener, errorListener, rawStderrListener);
  if (stderrBuffer.length > 0) {
    throw new Error(`Invocation of bun audit failed:\n${stderrBuffer.join("\n")}`);
  }
  const rawStderr = rawStderrBuffer.join("");
  if (rawStderr.includes(BUN_SKIPPED_REGISTRY_WARNING)) {
    // Bun omits the affected packages from the `--json` report and exits 0, so
    // only this warning can stop a partial audit from silently passing.
    throw new Error(`Invocation of bun audit failed:\n${rawStderr.trim()}`);
  }
  return stdoutBuffer;
}

/**
 * Convert Bun's report to the shape the Model understands. Bun's report has no
 * paths, so each advisory is attributed to the vulnerable module itself.
 */
function toAdvisories(parsedOutput: BunAuditReport) {
  const advisories: Record<
    string,
    {
      id: number;
      github_advisory_id: string;
      severity: BunAdvisory["severity"];
      module_name: string;
      title: string;
      url: string;
      findings: { paths: string[] }[];
    }
  > = {};
  for (const [moduleName, moduleAdvisories] of Object.entries(parsedOutput)) {
    for (const advisory of moduleAdvisories) {
      advisories[`${advisory.id}|${moduleName}`] = {
        id: advisory.id,
        github_advisory_id: gitHubAdvisoryUrlToAdvisoryKey(advisory.url),
        severity: advisory.severity,
        module_name: moduleName,
        title: advisory.title,
        url: advisory.url,
        findings: [{ paths: [moduleName] }],
      };
    }
  }
  return { advisories };
}

function metadata(parsedOutput: BunAuditReport) {
  const vulnerabilities = { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0 };
  for (const moduleAdvisories of Object.values(parsedOutput)) {
    for (const advisory of moduleAdvisories) {
      if (advisory.severity in vulnerabilities) {
        vulnerabilities[advisory.severity] += 1;
      }
      vulnerabilities.total += 1;
    }
  }
  return { vulnerabilities };
}

function printReport(
  parsedOutput: BunAuditReport,
  levels: AuditCiFullConfig["levels"],
  reportType: ReportType,
  outputFormat: "text" | "json",
) {
  const printReportObject = (text: string, object: unknown) => {
    if (outputFormat === "text") {
      console.log(blue, text);
    }
    console.log(JSON.stringify(object, undefined, 2));
  };
  switch (reportType) {
    case "full": {
      printReportObject("Bun audit report JSON:", parsedOutput);
      break;
    }
    case "important": {
      const relevantAdvisories: BunAuditReport = {};
      for (const [moduleName, moduleAdvisories] of Object.entries(parsedOutput)) {
        const relevant = moduleAdvisories.filter(
          (advisory) => advisory.severity !== "info" && levels[advisory.severity],
        );
        if (relevant.length > 0) {
          relevantAdvisories[moduleName] = relevant;
        }
      }
      printReportObject("Bun audit report results:", {
        advisories: relevantAdvisories,
        metadata: metadata(parsedOutput),
      });
      break;
    }
    case "summary": {
      printReportObject("Bun audit report summary:", metadata(parsedOutput));
      break;
    }
    case "failures":
    case "classified": {
      // Printed after the model filters allowlisted and below-threshold findings.
      break;
    }
    default: {
      reportType satisfies never;
      throw new Error(
        `Invalid report type: ${reportType as string}. Should be \`['important', 'full', 'summary', 'failures', 'classified']\`.`,
      );
    }
  }
}

export function report(
  parsedOutput: BunAuditReport,
  config: AuditCiFullConfig,
  reporter: (summary: Summary, config: ReportConfig, audit?: BunAuditReport) => Summary,
) {
  const { levels, "report-type": reportType, "output-format": outputFormat } = config;
  printReport(parsedOutput, levels, reportType, outputFormat);
  const model = new Model(config);
  const summary = model.load(toAdvisories(parsedOutput));
  if (reportType === "failures") {
    printFailuresReport(summary, outputFormat, "Bun", model.getFailingAdvisoryIds());
  } else if (reportType === "classified") {
    printClassifiedReport(model.getClassifiedReport(), outputFormat, "Bun");
  }
  return reporter(summary, config, parsedOutput);
}

/**
 * Audit your Bun project!
 *
 * @returns Returns the audit report summary on resolve, `Error` on rejection.
 */
export async function auditWithFullConfig(config: AuditCiFullConfig, reporter = reportAudit) {
  const parsedOutput = await runBunAudit(config);
  return report(parsedOutput, config, reporter);
}

/**
 * Audit your Bun project!
 *
 * @returns Returns the audit report summary on resolve, `Error` on rejection.
 */
export async function audit(config: AuditCiConfig, reporter = reportAudit) {
  const fullConfig = mapAuditCiConfigToAuditCiFullConfig(config);
  return await auditWithFullConfig(fullConfig, reporter);
}
