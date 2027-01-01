import type { NPMAuditReportV1, NPMAuditReportV2 } from "audit-types";
import {
  printAuditReport,
  printFailuresReport,
  reportAudit,
  type ReportConfig,
  runProgram,
} from "./common.js";
import {
  type AuditCiConfig,
  type AuditCiFullConfig,
  mapAuditCiConfigToAuditCiFullConfig,
} from "./config.js";
import Model, { type Summary } from "./model.js";

async function runNpmAudit(
  config: AuditCiFullConfig,
): Promise<NPMAuditReportV1.AuditResponse | NPMAuditReportV2.AuditResponse> {
  const {
    directory,
    registry,
    _npm,
    "skip-dev": skipDevelopmentDependencies,
    "extra-args": extraArguments,
  } = config;
  const npmExec = _npm || "npm";

  let stdoutBuffer: any = {};
  function outListener(data: any) {
    stdoutBuffer = { ...stdoutBuffer, ...data };
  }

  const stderrBuffer: any[] = [];
  function errorListener(line: any) {
    stderrBuffer.push(line);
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
  await runProgram(npmExec, cliArguments, options, outListener, errorListener);
  if (stderrBuffer.length > 0) {
    throw new Error(`Invocation of npm audit failed:\n${stderrBuffer.join("\n")}`);
  }
  return stdoutBuffer;
}
export function isV2Audit(
  parsedOutput: NPMAuditReportV1.Audit | NPMAuditReportV2.Audit,
): parsedOutput is NPMAuditReportV2.Audit {
  return "auditReportVersion" in parsedOutput && parsedOutput.auditReportVersion === 2;
}

function importantAdvisories(
  parsedOutput: NPMAuditReportV1.Audit | NPMAuditReportV2.Audit,
  levels: AuditCiFullConfig["levels"],
) {
  if (isV2Audit(parsedOutput)) {
    const advisories = parsedOutput.vulnerabilities;
    const relevantAdvisories: Record<string, NPMAuditReportV2.Advisory> = {};
    for (const [key, advisory] of Object.entries(advisories)) {
      if (advisory.severity !== "info" && levels[advisory.severity]) {
        relevantAdvisories[key] = advisory;
      }
    }
    return relevantAdvisories;
  }
  const advisories = parsedOutput.advisories;
  const relevantAdvisories: Record<string, NPMAuditReportV1.Advisory> = {};
  for (const [key, advisory] of Object.entries(advisories)) {
    if (advisory.severity !== "info" && levels[advisory.severity]) {
      relevantAdvisories[key] = advisory;
    }
  }
  return relevantAdvisories;
}

export function report(
  parsedOutput: NPMAuditReportV1.Audit | NPMAuditReportV2.Audit,
  config: AuditCiFullConfig,
  reporter: (
    summary: Summary,
    config: ReportConfig,
    audit: NPMAuditReportV1.Audit | NPMAuditReportV2.Audit,
  ) => Summary,
) {
  const { levels, "report-type": reportType, "output-format": outputFormat } = config;
  if (!config._quiet) {
    printAuditReport({
      label: "NPM",
      reportType,
      outputFormat,
      full: parsedOutput,
      important: () => ({
        advisories: importantAdvisories(parsedOutput, levels),
        metadata: parsedOutput.metadata,
      }),
      summary: () => parsedOutput.metadata,
    });
  }
  const model = new Model(config);
  const summary = model.load(parsedOutput);
  if (reportType === "failures" && !config._quiet) {
    printFailuresReport(summary, outputFormat, "NPM", model.getFailingAdvisoryIds());
  }
  return reporter(summary, config, parsedOutput);
}

/**
 * Audit your NPM project!
 *
 * @returns Returns the audit report summary on resolve, `Error` on rejection.
 */
export async function auditWithFullConfig(config: AuditCiFullConfig, reporter = reportAudit) {
  const parsedOutput = await runNpmAudit(config);
  if ("error" in parsedOutput) {
    const { code, summary } = parsedOutput.error;
    throw new Error(`code ${code}: ${summary}`);
  } else if ("message" in parsedOutput) {
    throw new Error(parsedOutput.message);
  }
  return report(parsedOutput, config, reporter);
}

/**
 * Audit your NPM project!
 *
 * @returns Returns the audit report summary on resolve, `Error` on rejection.
 */
export async function audit(config: AuditCiConfig, reporter = reportAudit) {
  const fullConfig = mapAuditCiConfigToAuditCiFullConfig(config);
  return await auditWithFullConfig(fullConfig, reporter);
}
