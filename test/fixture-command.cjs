/* eslint-disable @typescript-eslint/no-var-requires */
// Replay historical audit responses through the real process/stream parser.
const fs = require("fs");
const path = require("path");
const command = process.argv[2];
const arguments_ = process.argv.slice(3);
const directory = path.basename(process.cwd());
const registryIndex = arguments_.indexOf("--registry");
const registry = registryIndex < 0 ? "" : arguments_[registryIndex + 1];

function load(name) {
  return JSON.parse(
    fs.readFileSync(
      path.join(__dirname, "audit-fixtures", `${name}.json`),
      "utf8"
    )
  );
}

if (command === "npm" && registry) {
  const code = registry.includes("nonexistent")
    ? "ENOTFOUND"
    : registry.includes("localhost")
    ? "ECONNREFUSED"
    : "ENOAUDIT";
  console.log(
    JSON.stringify({
      error: { code, summary: "registry does not support audit" },
    })
  );
  if (load("version") === 1) process.stderr.write(`code ${code}\n`);
} else {
  const berry = directory.includes("berry");
  const production =
    arguments_.includes("--environment") || arguments_.includes("--groups");
  let reports = [];
  if (directory.includes("workspace") && !directory.includes("empty")) {
    reports = [load("high"), load("moderate")];
    if (berry && !production) reports.unshift(load("critical"));
    if (!berry) {
      for (const report of reports) {
        for (const advisory of Object.values(report.advisories)) {
          for (const finding of advisory.findings) {
            finding.paths = finding.paths.map(
              (value) =>
                `audit-ci-yarn-workspace-${advisory.severity}-vulnerability>${value}`
            );
          }
        }
      }
    }
  } else if (
    directory.includes("whitelisted-path") ||
    directory.includes("allowlisted-path")
  ) {
    reports = [load("paths")];
  } else if (
    !directory.includes("none") &&
    !directory.includes("empty") &&
    !directory.includes("skip-dev")
  ) {
    const level = ["critical", "high", "moderate", "low"].find((value) =>
      directory.endsWith(value)
    );
    if (level) reports = [load(level)];
  }
  const report = load("none");
  for (const item of reports) Object.assign(report.advisories, item.advisories);
  if (berry) {
    const advisories = {};
    for (const item of reports) {
      for (const advisory of Object.values(item.advisories)) {
        advisories[advisory.github_advisory_id] = advisory;
      }
    }
    report.advisories = advisories;
  }
  if (command === "npm" || berry) {
    console.log(JSON.stringify(report));
  } else {
    for (const advisory of Object.values(report.advisories)) {
      if (load("version") === 1 && advisory.severity === "low")
        advisory.id = 577;
      console.log(
        JSON.stringify({
          type: "auditAdvisory",
          data: { advisory, resolution: {} },
        })
      );
    }
    console.log(
      JSON.stringify({ type: "auditSummary", data: report.metadata })
    );
  }
}
