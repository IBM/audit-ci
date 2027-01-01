import { describe, expect, it, vi } from "vitest";
import Allowlist from "../lib/allowlist.js";
import { type BunAuditReport, report } from "../lib/bun-auditor.js";
import { type AuditCiFullConfig } from "../lib/config.js";
import type { ClassifiedReport } from "../lib/model.js";
import untypedReportBunSeverities from "./bun-severities/bun-output.json" with { type: "json" };
import untypedReportBunTransitive from "./bun-transitive/bun-output.json" with { type: "json" };
import { config as baseConfig, summaryWithDefault, testDirectory } from "./common.js";

const reportBunSeverities = untypedReportBunSeverities as BunAuditReport;
const reportBunTransitive = untypedReportBunTransitive as BunAuditReport;

function config(additions: Omit<Parameters<typeof baseConfig>[0], "package-manager">) {
  return baseConfig({ ...additions, "package-manager": "bun" });
}

describe("bun-auditor", () => {
  it("prints full report with critical severity", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        "report-type": "full",
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-xvch-5gv4-984h"],
        advisoryPathsFound: ["GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("does not report critical severity if it set to false", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: false },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(summaryWithDefault());
  });
  it("reports high severity and above", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { high: true },
        "report-type": "summary",
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical", "high"],
        advisoriesFound: [
          "GHSA-35jh-r3h4-6jhm",
          "GHSA-p6mc-m468-83gw",
          "GHSA-r5fr-rjxr-66jc",
          "GHSA-xvch-5gv4-984h",
        ],
        advisoryPathsFound: [
          "GHSA-35jh-r3h4-6jhm|lodash",
          "GHSA-p6mc-m468-83gw|lodash",
          "GHSA-r5fr-rjxr-66jc|lodash",
          "GHSA-xvch-5gv4-984h|minimist",
        ],
      }),
    );
  });
  it("reports every severity level", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { low: true },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical", "high", "low", "moderate"],
        advisoriesFound: [
          "GHSA-29mw-wpgm-hmr9",
          "GHSA-35jh-r3h4-6jhm",
          "GHSA-c6rq-rjc2-86v2",
          "GHSA-p6mc-m468-83gw",
          "GHSA-r5fr-rjxr-66jc",
          "GHSA-vh95-rmgr-6w4m",
          "GHSA-xvch-5gv4-984h",
          "GHSA-xxjr-mmjv-4gpg",
        ],
        advisoryPathsFound: [
          "GHSA-29mw-wpgm-hmr9|lodash",
          "GHSA-35jh-r3h4-6jhm|lodash",
          "GHSA-c6rq-rjc2-86v2|chownr",
          "GHSA-p6mc-m468-83gw|lodash",
          "GHSA-r5fr-rjxr-66jc|lodash",
          "GHSA-vh95-rmgr-6w4m|minimist",
          "GHSA-xvch-5gv4-984h|minimist",
          "GHSA-xxjr-mmjv-4gpg|lodash",
        ],
      }),
    );
  });
  it("ignores an advisory if it is allowlisted", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist(["GHSA-xvch-5gv4-984h"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesFound: ["GHSA-xvch-5gv4-984h"],
      }),
    );
  });
  it("ignores an advisory if it is allowlisted using a NSPRecord", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist([
          {
            "GHSA-xvch-5gv4-984h": {
              active: true,
            },
          },
        ]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesFound: ["GHSA-xvch-5gv4-984h"],
      }),
    );
  });
  it("does not ignore an advisory that is not allowlisted using a NSPRecord", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist([
          "GHSA-cff4-rrq6-h78w",
          {
            "GHSA-xvch-5gv4-984h": {
              active: false,
            },
          },
        ]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesNotFound: ["GHSA-cff4-rrq6-h78w"],
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-xvch-5gv4-984h"],
        advisoryPathsFound: ["GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("ignores an advisory that has not expired", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist([
          {
            "GHSA-xvch-5gv4-984h": {
              active: true,
              expiry: new Date(Date.now() + 9000).toISOString(),
            },
          },
        ]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesFound: ["GHSA-xvch-5gv4-984h"],
      }),
    );
  });
  it("does not ignore an advisory that has expired", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist([
          {
            "GHSA-xvch-5gv4-984h": {
              active: true,
              expiry: new Date(Date.now() - 9000).toISOString(),
            },
          },
        ]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-xvch-5gv4-984h"],
        advisoryPathsFound: ["GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("ignores an advisory if its module is allowlisted", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist(["minimist"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedModulesFound: ["minimist"],
      }),
    );
  });
  it("ignores an advisory if its path is allowlisted", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist(["GHSA-xvch-5gv4-984h|minimist"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: ["GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("ignores advisories matching a wildcard allowlist path", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { low: true },
        allowlist: new Allowlist(["*|lodash", "*|minimist*"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: [
          "GHSA-29mw-wpgm-hmr9|lodash",
          "GHSA-35jh-r3h4-6jhm|lodash",
          "GHSA-p6mc-m468-83gw|lodash",
          "GHSA-r5fr-rjxr-66jc|lodash",
          "GHSA-vh95-rmgr-6w4m|minimist",
          "GHSA-xvch-5gv4-984h|minimist",
          "GHSA-xxjr-mmjv-4gpg|lodash",
        ],
        failedLevelsFound: ["low"],
        advisoriesFound: ["GHSA-c6rq-rjc2-86v2"],
        advisoryPathsFound: ["GHSA-c6rq-rjc2-86v2|chownr"],
      }),
    );
  });
  it("reports only vulnerabilities with a not allowlisted path", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { low: true },
        allowlist: new Allowlist(["GHSA-29mw-wpgm-hmr9|lodash", "GHSA-vh95-rmgr-6w4m|minimist"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: ["GHSA-29mw-wpgm-hmr9|lodash", "GHSA-vh95-rmgr-6w4m|minimist"],
        failedLevelsFound: ["critical", "high", "low", "moderate"],
        advisoriesFound: [
          "GHSA-35jh-r3h4-6jhm",
          "GHSA-c6rq-rjc2-86v2",
          "GHSA-p6mc-m468-83gw",
          "GHSA-r5fr-rjxr-66jc",
          "GHSA-xvch-5gv4-984h",
          "GHSA-xxjr-mmjv-4gpg",
        ],
        advisoryPathsFound: [
          "GHSA-35jh-r3h4-6jhm|lodash",
          "GHSA-c6rq-rjc2-86v2|chownr",
          "GHSA-p6mc-m468-83gw|lodash",
          "GHSA-r5fr-rjxr-66jc|lodash",
          "GHSA-xvch-5gv4-984h|minimist",
          "GHSA-xxjr-mmjv-4gpg|lodash",
        ],
      }),
    );
  });
  it("does not ignore an advisory that is not allowlisted", () => {
    const summary = report(
      reportBunSeverities,
      config({
        directory: testDirectory("bun-severities"),
        levels: { critical: true },
        allowlist: new Allowlist(["GHSA-cff4-rrq6-h78w"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesNotFound: ["GHSA-cff4-rrq6-h78w"],
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-xvch-5gv4-984h"],
        advisoryPathsFound: ["GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("attributes transitive advisories to the vulnerable module, not the dependent", () => {
    const summary = report(
      reportBunTransitive,
      config({
        directory: testDirectory("bun-transitive"),
        levels: { critical: true },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-xvch-5gv4-984h"],
        advisoryPathsFound: ["GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("allowlists a transitive advisory by its module path", () => {
    const summary = report(
      reportBunTransitive,
      config({
        directory: testDirectory("bun-transitive"),
        levels: { low: true },
        allowlist: new Allowlist(["GHSA-xvch-5gv4-984h|minimist", "GHSA-vh95-rmgr-6w4m|minimist"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: ["GHSA-vh95-rmgr-6w4m|minimist", "GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("does not match a > chain path allowlist, because Bun reports no dependency chains", () => {
    const summary = report(
      reportBunTransitive,
      config({
        directory: testDirectory("bun-transitive"),
        levels: { critical: true },
        allowlist: new Allowlist(["GHSA-xvch-5gv4-984h|mkdirp>minimist"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsNotFound: ["GHSA-xvch-5gv4-984h|mkdirp>minimist"],
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-xvch-5gv4-984h"],
        advisoryPathsFound: ["GHSA-xvch-5gv4-984h|minimist"],
      }),
    );
  });
  it("treats the same advisory on separate modules independently", () => {
    const advisoryUrl = "https://github.com/advisories/GHSA-35jh-r3h4-6jhm";
    const reportTwoModules = {
      "lodash-es": [
        {
          id: 1,
          url: advisoryUrl,
          title: "Command Injection in lodash",
          severity: "high",
          vulnerable_versions: "<4.17.21",
        },
      ],
      lodash: [
        {
          id: 2,
          url: advisoryUrl,
          title: "Command Injection in lodash",
          severity: "high",
          vulnerable_versions: "<4.17.21",
        },
      ],
    } satisfies BunAuditReport;
    const summary = report(
      reportTwoModules,
      config({
        levels: { high: true },
        allowlist: new Allowlist(["GHSA-35jh-r3h4-6jhm|lodash"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: ["GHSA-35jh-r3h4-6jhm|lodash"],
        failedLevelsFound: ["high"],
        advisoriesFound: ["GHSA-35jh-r3h4-6jhm"],
        advisoryPathsFound: ["GHSA-35jh-r3h4-6jhm|lodash-es"],
      }),
    );
  });
  it("does not fail for info severity advisories", () => {
    const reportInfo = {
      example: [
        {
          id: 1,
          url: "https://github.com/advisories/GHSA-test-test-test",
          title: "Informational",
          severity: "info",
          vulnerable_versions: "*",
        },
      ],
    } satisfies BunAuditReport;
    const summary = report(reportInfo, config({ levels: { low: true } }), (_summary) => _summary);
    expect(summary).to.eql(
      summaryWithDefault({
        advisoriesFound: ["GHSA-test-test-test"],
        advisoryPathsFound: ["GHSA-test-test-test|example"],
      }),
    );
  });
  it("keeps the URL as the advisory key when it is not a GitHub advisory", () => {
    const advisoryUrl = "https://nvd.nist.gov/vuln/detail/CVE-2020-0001";
    const reportCve = {
      example: [
        {
          id: 1,
          url: advisoryUrl,
          title: "CVE example",
          severity: "critical",
          vulnerable_versions: "*",
        },
      ],
    } satisfies BunAuditReport;
    const summary = report(
      reportCve,
      config({ levels: { critical: true } }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: [advisoryUrl],
        advisoryPathsFound: [`${advisoryUrl}|example`],
      }),
    );
  });
  it("fails closed when an advisory has an unsupported severity", () => {
    const reportUnknownSeverity = {
      example: [
        {
          id: 1,
          url: "https://github.com/advisories/GHSA-test-test-test",
          title: "example",
          severity: "medium",
          vulnerable_versions: "*",
        },
      ],
    } as unknown as BunAuditReport;
    expect(() =>
      report(reportUnknownSeverity, config({ levels: { low: true } }), (_summary) => _summary),
    ).toThrow("Unsupported severity");
  });
  it("fails closed when an advisory has no URL", () => {
    const reportMissingUrl = {
      example: [{ id: 1, title: "example", severity: "critical", vulnerable_versions: "*" }],
    } as unknown as BunAuditReport;
    expect(() =>
      report(reportMissingUrl, config({ levels: { critical: true } }), (_summary) => _summary),
    ).toThrow(TypeError);
  });
  it("fails closed when a module's advisories are not an array", () => {
    const reportMalformed = { example: "not-an-array" } as unknown as BunAuditReport;
    expect(() =>
      report(reportMalformed, config({ levels: { critical: true } }), (_summary) => _summary),
    ).toThrow(TypeError);
  });
  it("throws for an invalid report type", () => {
    expect(() =>
      report(
        reportBunSeverities,
        config({ "report-type": "invalid" as AuditCiFullConfig["report-type"] }),
        (_summary) => _summary,
      ),
    ).toThrow("Invalid report type");
  });
  it("skips the text header in json output mode", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const summary = report(
        reportBunSeverities,
        config({ levels: { low: true }, "output-format": "json" }),
        (_summary) => _summary,
      );
      expect(summary.advisoriesFound.length).toBeGreaterThan(0);
      expect(logSpy).toHaveBeenCalled();
    } finally {
      logSpy.mockRestore();
    }
  });
  it("passes with no vulnerabilities", () => {
    const summary = report(
      {},
      config({
        directory: testDirectory("bun-severities"),
        levels: { low: true },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(summaryWithDefault());
  });
  it("passes with no vulnerabilities when skip-dev is true", () => {
    const summary = report(
      {},
      config({
        directory: testDirectory("bun-severities"),
        levels: { low: true },
        "skip-dev": true,
        "report-type": "important",
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(summaryWithDefault());
  });
  it("prints a classified report in classified report mode", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      report(
        reportBunSeverities,
        config({
          directory: testDirectory("bun-severities"),
          levels: { critical: true },
          "report-type": "classified",
          "output-format": "json",
        }),
        (_summary) => _summary,
      );
      const parsed = JSON.parse(String(logSpy.mock.calls[0]?.[0])) as ClassifiedReport;
      expect(parsed.unallowed).toEqual([
        expect.objectContaining({
          id: "GHSA-xvch-5gv4-984h",
          severity: "critical",
          module: "minimist",
          paths: ["minimist"],
        }),
      ]);
      expect(parsed.summary).toEqual({ status: "vulnerabilities-found", count: 1 });
    } finally {
      logSpy.mockRestore();
    }
  });
  it("prints only failing advisories in failures report mode", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      report(
        reportBunSeverities,
        config({
          levels: { critical: true },
          "report-type": "failures",
          "output-format": "json",
        }),
        (_summary) => _summary,
      );
      expect(logSpy.mock.calls).toEqual([
        [
          JSON.stringify(
            {
              advisories: [
                {
                  id: "GHSA-xvch-5gv4-984h",
                  url: "https://github.com/advisories/GHSA-xvch-5gv4-984h",
                  paths: ["minimist"],
                },
              ],
              failedLevelsFound: ["critical"],
            },
            undefined,
            2,
          ),
        ],
      ]);
    } finally {
      logSpy.mockRestore();
    }
  });
});
