// Standalone example: render npm 7+ audit results as a `yarn audit`-style
// table using audit-ci's programmatic API and cli-table3.
//
//   npm install --save-dev audit-ci cli-table3
//
// Notes:
// - audit-ci prints its built-in report before the custom reporter runs;
//   summary/json keeps that output to a small metadata object.
// - The raw audit JSON is passed as the third reporter argument at runtime,
//   but is not yet part of the public TypeScript reporter signature.
// - A custom reporter replaces the default pass/fail reporter, so it must
//   still throw when findings fail the configured severity thresholds.

import { gitHubAdvisoryIdToUrl, gitHubAdvisoryUrlToAdvisoryKey, npmAudit } from "audit-ci";
import Table from "cli-table3";

function reportTable(summary, _config, audit) {
  // summary.advisoryPathsFound is a flattened list of `GHSA-...|dep>chain`
  // strings. Group the paths by advisory id for the table.
  const pathsById = new Map();
  for (const entry of summary.advisoryPathsFound) {
    const separator = entry.indexOf("|");
    if (separator === -1) {
      continue;
    }
    const id = entry.slice(0, separator);
    const path = entry.slice(separator + 1);
    const paths = pathsById.get(id);
    if (paths) {
      paths.push(path);
    } else {
      pathsById.set(id, [path]);
    }
  }

  // Only report advisories that counted toward failure (respects allowlists
  // and configured severity thresholds).
  const activeIds = new Set(summary.advisoriesFound);
  const table = new Table({
    head: ["Severity", "Module", "Advisory", "Vulnerable range", "Recommendation", "Paths"],
    wordWrap: true,
    style: { head: [], border: [] },
  });

  if (audit.auditReportVersion === 2) {
    for (const [moduleName, vulnerability] of Object.entries(audit.vulnerabilities)) {
      for (const via of vulnerability.via) {
        if (typeof via === "string") {
          continue;
        }

        const id = gitHubAdvisoryUrlToAdvisoryKey(via.url);
        if (!activeIds.has(id)) {
          continue;
        }

        let recommendation = "Run `npm audit fix`";
        if (vulnerability.fixAvailable === false) {
          recommendation = "No fix available";
        } else if (
          vulnerability.fixAvailable !== true &&
          typeof vulnerability.fixAvailable === "object" &&
          vulnerability.fixAvailable !== null
        ) {
          recommendation = `Upgrade ${vulnerability.fixAvailable.name} to ${vulnerability.fixAvailable.version}`;
        }

        table.push([
          via.severity,
          moduleName,
          `${via.title}\n${gitHubAdvisoryIdToUrl(id)}`,
          via.range,
          recommendation,
          (pathsById.get(id) ?? []).join("\n"),
        ]);
      }
    }
  }

  if (table.length > 0) {
    console.log(table.toString());
  }

  if (summary.failedLevelsFound.length > 0) {
    throw new Error(
      `Failed security audit due to ${summary.failedLevelsFound.join(", ")} vulnerabilities.\n` +
        `Vulnerable advisories are:\n${summary.advisoriesFound
          .map((element) => gitHubAdvisoryIdToUrl(element))
          .join("\n")}`,
    );
  }
  return summary;
}

try {
  await npmAudit(
    {
      directory: "./",
      moderate: true,
      "report-type": "summary",
      "output-format": "json",
    },
    reportTable,
  );
  console.log("Passed npm security audit.");
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
