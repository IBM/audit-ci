import type { PNPMAuditReport } from "audit-types";
import { spawnSync } from "cross-spawn";
import * as semver from "semver";
import { blue, yellow } from "./colors.js";
import {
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

const MINIMUM_PNPM_AUDIT_REGISTRY_VERSION = "5.4.0";

async function runPnpmAudit(config: AuditCiFullConfig): Promise<PNPMAuditReport.AuditResponse> {
  const {
    directory,
    registry,
    _pnpm,
    "skip-dev": skipDevelopmentDependencies,
    "extra-args": extraArguments,
  } = config;
  const pnpmExec = _pnpm || "pnpm";

  const stdoutBuffer: any = {};
  function outListener(data: unknown) {
    // Object.assign is used here instead of the spread operator for minor performance gains.
    Object.assign(stdoutBuffer, data);
  }

  const stderrBuffer: unknown[] = [];
  function errorListener(line: unknown) {
    stderrBuffer.push(line);
  }

  const cliArguments = ["audit", "--json"];
  if (registry) {
    const pnpmVersion = getPnpmVersion(pnpmExec, directory);

    if (pnpmAuditSupportsRegistry(pnpmVersion)) {
      cliArguments.push("--registry", registry);
    } else {
      console.warn(
        yellow,
        `Update PNPM to version >=${MINIMUM_PNPM_AUDIT_REGISTRY_VERSION} to use the --registry flag`,
      );
    }
  }
  if (skipDevelopmentDependencies) {
    cliArguments.push("--prod");
  }
  if (extraArguments) {
    cliArguments.push(...extraArguments);
  }
  const options = { cwd: directory };
  await runProgram(pnpmExec, cliArguments, options, outListener, errorListener);
  if (stderrBuffer.length > 0) {
    throw new Error(`Invocation of pnpm audit failed:\n${stderrBuffer.join("\n")}`);
  }
  return stdoutBuffer;
}

function printReport(
  parsedOutput: PNPMAuditReport.Audit,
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
      printReportObject("PNPM audit report JSON:", parsedOutput);
      break;
    }
    case "important": {
      const { advisories, metadata } = parsedOutput;

      const advisoryKeys = Object.keys(advisories);

      const relevantAdvisoryLevels = advisoryKeys.filter((advisory) => {
        const severity = advisories[advisory].severity;
        return severity !== "info" && levels[severity];
      });

      const relevantAdvisories: Record<string, PNPMAuditReport.Advisory> = {};
      for (const advisory of relevantAdvisoryLevels) {
        relevantAdvisories[advisory] = advisories[advisory];
      }

      const keyFindings = {
        advisories: relevantAdvisories,
        metadata: metadata,
      };
      printReportObject("PNPM audit report results:", keyFindings);
      break;
    }
    case "summary": {
      printReportObject("PNPM audit report summary:", parsedOutput.metadata);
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
  parsedOutput: PNPMAuditReport.Audit,
  config: AuditCiFullConfig,
  reporter: (summary: Summary, config: ReportConfig, audit?: PNPMAuditReport.Audit) => Summary,
) {
  const { levels, "report-type": reportType, "output-format": outputFormat } = config;
  printReport(parsedOutput, levels, reportType, outputFormat);
  const model = new Model(config);
  const summary = model.load(parsedOutput);
  if (reportType === "failures") {
    printFailuresReport(summary, outputFormat, "PNPM", model.getFailingAdvisoryIds());
  } else if (reportType === "classified") {
    printClassifiedReport(model.getClassifiedReport(), outputFormat, "PNPM");
  }
  return reporter(summary, config, parsedOutput);
}

/**
 * Audit your PNPM project!
 *
 * @returns Returns the audit report summary on resolve, `Error` on rejection.
 */
export async function auditWithFullConfig(config: AuditCiFullConfig, reporter = reportAudit) {
  const parsedOutput = await runPnpmAudit(config);
  if ("error" in parsedOutput) {
    const { code, summary, message }: { code?: string; summary?: string; message?: string } =
      parsedOutput.error;
    throw new Error(`code ${code}: ${summary ?? message ?? "Unknown audit error"}`);
  }
  return report(parsedOutput, config, reporter);
}

/**
 * Run audit-ci with PNPM.
 */
export async function audit(config: AuditCiConfig, reporter = reportAudit) {
  const fullConfig = mapAuditCiConfigToAuditCiFullConfig(config);
  return await auditWithFullConfig(fullConfig, reporter);
}

function pnpmAuditSupportsRegistry(pnpmVersion: string | semver.SemVer): boolean {
  return semver.gte(pnpmVersion, MINIMUM_PNPM_AUDIT_REGISTRY_VERSION);
}

function getPnpmVersion(pnpmExec: string, cwd?: string): string {
  const result = spawnSync(pnpmExec, ["-v"], { cwd, encoding: "utf8" });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(`PNPM version lookup failed: ${result.stderr}`);
  }
  return result.stdout.trim();
}
