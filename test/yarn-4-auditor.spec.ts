import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import Allowlist from "../lib/allowlist.js";
import { reportBerryTree } from "../lib/yarn-auditor.js";
import { config, summaryWithDefault, testDirectory } from "./common.js";

// Real `yarn npm audit --recursive --json --all` output captured from the
// standalone Yarn 4.2.2 binary (`test/yarn-4.2.2.cjs`) against the committed
// `test/yarn-4-*` fixture projects. Yarn 4 emits NDJSON advisory trees.
const version = "4.2.2";
const yarnFixtureDirectory = (name: string) => `yarn-4-${name}`;

function readYarn4AuditOutput(directoryName: string): unknown[] {
  const raw = readFileSync(testDirectory(`${directoryName}/output.json`), "utf8").trim();
  if (raw.length === 0) {
    return [];
  }
  return raw.split("\n").map((line) => JSON.parse(line) as unknown);
}

function reportYarn4(
  name: string,
  additions: Omit<Parameters<typeof config>[0], "package-manager">,
  reporter: (
    summary: ReturnType<typeof summaryWithDefault>,
  ) => ReturnType<typeof summaryWithDefault>,
) {
  const directory = yarnFixtureDirectory(name);
  return reportBerryTree(
    readYarn4AuditOutput(directory),
    config({ ...additions, "package-manager": "yarn", directory: testDirectory(directory) }),
    reporter,
    version,
  );
}

describe("yarn-4-auditor (recorded real Yarn 4.2.2 output)", { timeout: 10_000 }, () => {
  it("prints full report with critical severity", () => {
    const summary = reportYarn4(
      "critical",
      { levels: { critical: true }, "report-type": "full" },
      (s) => s,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-28xh-wpgr-7fm8"],
        advisoryPathsFound: ["GHSA-28xh-wpgr-7fm8|open"],
      }),
    );
  });

  it("does not report critical severity if set to false", () => {
    expect(reportYarn4("critical", { levels: { critical: false } }, (s) => s)).to.eql(
      summaryWithDefault(),
    );
  });

  it("reports summary with high severity", () => {
    expect(
      reportYarn4("high", { levels: { high: true }, "report-type": "summary" }, (s) => s),
    ).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["high"],
        advisoriesFound: ["GHSA-hrpp-h998-j3pp"],
        advisoryPathsFound: ["GHSA-hrpp-h998-j3pp|qs"],
      }),
    );
  });

  it("reports important info with moderate severity", () => {
    expect(
      reportYarn4("moderate", { levels: { moderate: true }, "report-type": "important" }, (s) => s),
    ).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
        advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
      }),
    );
  });

  it("does not report moderate severity if set to false", () => {
    expect(reportYarn4("moderate", { levels: { moderate: false } }, (s) => s)).to.eql(
      summaryWithDefault(),
    );
  });

  it("reports low severity", () => {
    expect(reportYarn4("low", { levels: { low: true } }, (s) => s)).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["low"],
        advisoriesFound: ["GHSA-c6rq-rjc2-86v2"],
        advisoryPathsFound: ["GHSA-c6rq-rjc2-86v2|chownr"],
      }),
    );
  });

  it("ignores an advisory if it is allowlisted", () => {
    expect(
      reportYarn4(
        "moderate",
        { levels: { moderate: true }, allowlist: new Allowlist(["GHSA-rvg8-pwq2-xj7q"]) },
        (s) => s,
      ),
    ).to.eql(summaryWithDefault({ allowlistedAdvisoriesFound: ["GHSA-rvg8-pwq2-xj7q"] }));
  });

  it("ignores an advisory if it is allowlisted using a NSPRecord", () => {
    expect(
      reportYarn4(
        "moderate",
        {
          levels: { moderate: true },
          allowlist: new Allowlist([{ "GHSA-rvg8-pwq2-xj7q": { active: true } }]),
        },
        (s) => s,
      ),
    ).to.eql(summaryWithDefault({ allowlistedAdvisoriesFound: ["GHSA-rvg8-pwq2-xj7q"] }));
  });

  it("does not ignore an advisory that has expired", () => {
    expect(
      reportYarn4(
        "moderate",
        {
          levels: { moderate: true },
          allowlist: new Allowlist([
            {
              "GHSA-rvg8-pwq2-xj7q": {
                active: true,
                expiry: new Date(Date.now() - 9000).toISOString(),
              },
            },
          ]),
        },
        (s) => s,
      ),
    ).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
        advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
      }),
    );
  });

  it("passes with no vulnerabilities", () => {
    expect(reportYarn4("workspace-empty", { levels: { low: true } }, (s) => s)).to.eql(
      summaryWithDefault(),
    );
  });

  it("supports per-package allowlisting of workspace-rooted advisories", () => {
    expect(
      reportYarn4(
        "moderate",
        { levels: { moderate: true }, allowlist: new Allowlist(["base64url"]) },
        (s) => s,
      ),
    ).to.eql(summaryWithDefault({ allowlistedModulesFound: ["base64url"] }));
  });

  it("prints vulnerability totals on summary/important for Yarn 4", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      reportYarn4("high", { levels: { high: true }, "report-type": "summary" }, (s) => s);
      expect(log).toHaveBeenCalledWith(
        JSON.stringify(
          { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0 } },
          undefined,
          2,
        ),
      );
    } finally {
      log.mockRestore();
    }
  });
});
