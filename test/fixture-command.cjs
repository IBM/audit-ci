// Replay historical audit responses through the real process/stream parser.
const fs = require("fs");
const path = require("path");
const command = process.argv[2];
const args = process.argv.slice(3);
const directory = path.basename(process.cwd());
const registryIndex = args.indexOf("--registry");
const registry = registryIndex < 0 ? "" : args[registryIndex + 1];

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
    args.includes("--environment") || args.includes("--groups");
  let reports = [];
  if (directory.includes("workspace") && !directory.includes("empty")) {
    reports = [load("high"), load("moderate")];
    if (berry && !production) reports.unshift(load("critical"));
    if (!berry) {
      reports.forEach((report) => {
        Object.values(report.advisories).forEach((advisory) => {
          advisory.findings.forEach((finding) => {
            finding.paths = finding.paths.map(
              (value) =>
                `audit-ci-yarn-workspace-${advisory.severity}-vulnerability>${value}`
            );
          });
        });
      });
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
  reports.forEach((item) => Object.assign(report.advisories, item.advisories));
  if (command === "npm" || berry) {
    console.log(JSON.stringify(report));
  } else {
    Object.values(report.advisories).forEach((advisory) => {
      if (load("version") === 1 && advisory.severity === "low")
        advisory.id = 577;
      console.log(
        JSON.stringify({
          type: "auditAdvisory",
          data: { advisory, resolution: {} },
        })
      );
    });
    console.log(
      JSON.stringify({ type: "auditSummary", data: report.metadata })
    );
  }
}
