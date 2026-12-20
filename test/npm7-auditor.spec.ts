import { type NPMAuditReportV2 } from "audit-types";
import semver from "semver";
import { describe, expect, it, vi } from "vitest";
import Allowlist from "../lib/allowlist.js";
import { auditWithFullConfig, report } from "../lib/npm-auditor.js";
import { config as baseConfig, summaryWithDefault, testDirectory } from "./common.js";
import untypedReportNpmAllowlistedPath from "./npm-allowlisted-path/npm7-output.json" with { type: "json" };
import untypedReportNpmCritical from "./npm-critical/npm7-output.json" with { type: "json" };
import untypedReportNpmHighSeverity from "./npm-high/npm7-output.json" with { type: "json" };
import untypedReportNpmLow from "./npm-low/npm7-output.json" with { type: "json" };
import untypedReportNpmModerateSeverity from "./npm-moderate/npm7-output.json" with { type: "json" };
import untypedReportNpmNone from "./npm-none/npm7-output.json" with { type: "json" };
import untypedReportNpmSkipDevelopment from "./npm-skip-dev/npm-output.json" with { type: "json" };
import untypedReportNpmDirectAndTransitive from "./npm7-direct-and-transitive/npm7-output.json" with { type: "json" };

const reportNpmAllowlistedPath =
  untypedReportNpmAllowlistedPath as unknown as NPMAuditReportV2.Audit;
const reportNpmCritical = untypedReportNpmCritical as unknown as NPMAuditReportV2.Audit;
const reportNpmDirectAndTransitive =
  untypedReportNpmDirectAndTransitive as unknown as NPMAuditReportV2.Audit;
const reportNpmHighSeverity = untypedReportNpmHighSeverity as unknown as NPMAuditReportV2.Audit;
const reportNpmLow = untypedReportNpmLow as unknown as NPMAuditReportV2.Audit;
const reportNpmModerateSeverity =
  untypedReportNpmModerateSeverity as unknown as NPMAuditReportV2.Audit;
const reportNpmNone = untypedReportNpmNone as unknown as NPMAuditReportV2.Audit;
const reportNpmSkipDevelopment =
  untypedReportNpmSkipDevelopment as unknown as NPMAuditReportV2.Audit;

const nodeVersion = process.version;

function config(additions: Omit<Parameters<typeof baseConfig>[0], "package-manager">) {
  return baseConfig({ ...additions, "package-manager": "npm" });
}

describe("npm7-auditor", () => {
  it("prints full report with critical severity", () => {
    const summary = report(
      reportNpmCritical,
      config({
        directory: testDirectory("npm-critical"),
        levels: { critical: true },
        "report-type": "full",
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-28xh-wpgr-7fm8"],
        advisoryPathsFound: ["GHSA-28xh-wpgr-7fm8|open"],
      }),
    );
  });
  it("does not report critical severity if it set to false", () => {
    const summary = report(
      reportNpmCritical,
      config({
        directory: testDirectory("npm-critical"),
        levels: { critical: false },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(summaryWithDefault());
  });
  it("reports summary with high severity", () => {
    const summary = report(
      reportNpmHighSeverity,
      config({
        directory: testDirectory("npm-high"),
        levels: { high: true },
        "report-type": "summary",
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["high"],
        advisoriesFound: ["GHSA-hrpp-h998-j3pp"],
        advisoryPathsFound: ["GHSA-hrpp-h998-j3pp|qs"],
      }),
    );
  });
  it("reports important info with moderate severity", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: true },
        "report-type": "important",
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
        advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
      }),
    );
  });
  it("does not report moderate severity if it set to false", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: false },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(summaryWithDefault());
  });
  it("ignores an advisory if it is allowlisted", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: true },
        allowlist: new Allowlist(["GHSA-rvg8-pwq2-xj7q"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
      }),
    );
  });
  it("ignores an advisory if it is allowlisted using a NSPRecord", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: true },
        allowlist: new Allowlist([
          {
            "GHSA-rvg8-pwq2-xj7q": {
              active: true,
            },
          },
        ]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
      }),
    );
  });
  it("does not ignore an advisory that is not allowlisted", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: true },
        allowlist: new Allowlist(["GHSA-cff4-rrq6-h78w"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesNotFound: ["GHSA-cff4-rrq6-h78w"],
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
        advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
      }),
    );
  });
  it("does not ignore an advisory that is not allowlisted using a NSPRecord", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: true },
        allowlist: new Allowlist([
          "GHSA-cff4-rrq6-h78w",
          {
            "GHSA-rvg8-pwq2-xj7q": {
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
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
        advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
      }),
    );
  });
  it("ignores an advisory that has not expired", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: true },
        allowlist: new Allowlist([
          {
            "GHSA-rvg8-pwq2-xj7q": {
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
        allowlistedAdvisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
      }),
    );
  });
  it("does not ignore an advisory that has expired", () => {
    const summary = report(
      reportNpmModerateSeverity,
      config({
        directory: testDirectory("npm-moderate"),
        levels: { moderate: true },
        allowlist: new Allowlist([
          "GHSA-cff4-rrq6-h78w",
          {
            "GHSA-rvg8-pwq2-xj7q": {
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
        allowlistedAdvisoriesNotFound: ["GHSA-cff4-rrq6-h78w"],
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
        advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
      }),
    );
  });
  it("reports only vulnerabilities with a not allowlisted path", () => {
    const summary = report(
      reportNpmAllowlistedPath,
      config({
        directory: testDirectory("npm-allowlisted-path"),
        levels: { moderate: true },
        allowlist: new Allowlist([
          "*|github-build>axios",
          "GHSA-42xw-2xvc-qx8m|axios",
          "GHSA-42xw-2xvc-qx8m|github-build>*",
          "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
          "GHSA-pw2r-vq6v-hr8c|github-build>axios>follow-redirects",
        ]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        advisoriesFound: ["GHSA-4w2v-q235-vp99", "GHSA-74fj-2j2h-c42q", "GHSA-cph5-m8f7-6c5x"],
        failedLevelsFound: ["high"],
        allowlistedPathsFound: [
          "GHSA-42xw-2xvc-qx8m|axios",
          "GHSA-42xw-2xvc-qx8m|github-build>axios",
          "GHSA-4w2v-q235-vp99|github-build>axios",
          "GHSA-cph5-m8f7-6c5x|github-build>axios",
          "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
          "GHSA-pw2r-vq6v-hr8c|github-build>axios>follow-redirects",
        ],
        advisoryPathsFound: [
          "GHSA-4w2v-q235-vp99|axios",
          "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
          "GHSA-74fj-2j2h-c42q|github-build>axios>follow-redirects",
          "GHSA-cph5-m8f7-6c5x|axios",
        ],
      }),
    );
  });
  it("excludes allowlisted findings from the failures report", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      report(
        reportNpmAllowlistedPath,
        config({
          directory: testDirectory("npm-allowlisted-path"),
          levels: { moderate: true },
          "report-type": "failures",
          "output-format": "json",
          allowlist: new Allowlist([
            "*|github-build>axios",
            "GHSA-42xw-2xvc-qx8m|axios",
            "GHSA-42xw-2xvc-qx8m|github-build>*",
            "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
            "GHSA-pw2r-vq6v-hr8c|github-build>axios>follow-redirects",
          ]),
        }),
        (_summary) => _summary,
      );
      expect(logSpy.mock.calls).toEqual([
        [
          JSON.stringify(
            {
              advisories: [
                {
                  id: "GHSA-4w2v-q235-vp99",
                  url: "https://github.com/advisories/GHSA-4w2v-q235-vp99",
                  paths: ["axios"],
                },
                {
                  id: "GHSA-74fj-2j2h-c42q",
                  url: "https://github.com/advisories/GHSA-74fj-2j2h-c42q",
                  paths: ["axios>follow-redirects", "github-build>axios>follow-redirects"],
                },
                {
                  id: "GHSA-cph5-m8f7-6c5x",
                  url: "https://github.com/advisories/GHSA-cph5-m8f7-6c5x",
                  paths: ["axios"],
                },
              ],
              failedLevelsFound: ["high"],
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
  it("allowlist all vulnerabilities with an allowlisted path", () => {
    const summary = report(
      reportNpmAllowlistedPath,
      config({
        directory: testDirectory("npm-allowlisted-path"),
        levels: { moderate: true },
        allowlist: new Allowlist([
          "GHSA-42xw-2xvc-qx8m|axios",
          "GHSA-42xw-2xvc-qx8m|github-build>axios",
          "GHSA-4w2v-q235-vp99|axios",
          "GHSA-4w2v-q235-vp99|github-build>axios",
          "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
          "GHSA-74fj-2j2h-c42q|github-build>axios>follow-redirects",
          "GHSA-cph5-m8f7-6c5x|axios",
          "GHSA-cph5-m8f7-6c5x|github-build>axios",
          "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
          "GHSA-pw2r-vq6v-hr8c|github-build>axios>follow-redirects",
        ]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: [
          "GHSA-42xw-2xvc-qx8m|axios",
          "GHSA-42xw-2xvc-qx8m|github-build>axios",
          "GHSA-4w2v-q235-vp99|axios",
          "GHSA-4w2v-q235-vp99|github-build>axios",
          "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
          "GHSA-74fj-2j2h-c42q|github-build>axios>follow-redirects",
          "GHSA-cph5-m8f7-6c5x|axios",
          "GHSA-cph5-m8f7-6c5x|github-build>axios",
          "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
          "GHSA-pw2r-vq6v-hr8c|github-build>axios>follow-redirects",
        ],
      }),
    );
  });
  it("allowlist all vulnerabilities matching a wildcard allowlist path", () => {
    const summary = report(
      reportNpmAllowlistedPath,
      config({
        directory: testDirectory("npm-allowlisted-path"),
        levels: { moderate: true },
        allowlist: new Allowlist(["*|axios", "*|github-build>*", "*|axios>*"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: [
          "GHSA-42xw-2xvc-qx8m|axios",
          "GHSA-42xw-2xvc-qx8m|github-build>axios",
          "GHSA-4w2v-q235-vp99|axios",
          "GHSA-4w2v-q235-vp99|github-build>axios",
          "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
          "GHSA-74fj-2j2h-c42q|github-build>axios>follow-redirects",
          "GHSA-cph5-m8f7-6c5x|axios",
          "GHSA-cph5-m8f7-6c5x|github-build>axios",
          "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
          "GHSA-pw2r-vq6v-hr8c|github-build>axios>follow-redirects",
        ],
      }),
    );
  });
  it("reports both the direct and transitive paths to an advisory", () => {
    const summary = report(
      reportNpmDirectAndTransitive,
      config({
        directory: testDirectory("npm7-direct-and-transitive"),
        levels: { high: true },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["high"],
        advisoriesFound: ["GHSA-rp65-9cf3-cjxr"],
        advisoryPathsFound: [
          "GHSA-rp65-9cf3-cjxr|css-select>nth-check",
          "GHSA-rp65-9cf3-cjxr|renderkid>css-select>nth-check",
        ],
      }),
    );
  });
  it("does not allowlist an advisory when only one of its paths is allowlisted", () => {
    const summary = report(
      reportNpmDirectAndTransitive,
      config({
        directory: testDirectory("npm7-direct-and-transitive"),
        levels: { high: true },
        allowlist: new Allowlist(["GHSA-rp65-9cf3-cjxr|renderkid>css-select>nth-check"]),
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["high"],
        advisoriesFound: ["GHSA-rp65-9cf3-cjxr"],
        allowlistedPathsFound: ["GHSA-rp65-9cf3-cjxr|renderkid>css-select>nth-check"],
        advisoryPathsFound: ["GHSA-rp65-9cf3-cjxr|css-select>nth-check"],
      }),
    );
  });
  it("reports low severity", () => {
    const summary = report(
      reportNpmLow,
      config({
        directory: testDirectory("npm-low"),
        levels: { low: true },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["low"],
        advisoriesFound: ["GHSA-c6rq-rjc2-86v2"],
        advisoryPathsFound: ["GHSA-c6rq-rjc2-86v2|chownr"],
      }),
    );
  });
  it("passes with no vulnerabilities", () => {
    const summary = report(
      reportNpmNone,
      config({
        directory: testDirectory("npm-none"),
        levels: { low: true },
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(summaryWithDefault());
  });
  it("fails with error code ENOTFOUND on a non-existent site", async () => {
    await expect(
      auditWithFullConfig(
        config({
          directory: testDirectory("npm-low"),
          levels: { low: true },
          registry: "https://registry.nonexistentdomain0000000000.com",
        }),
      ),
    ).rejects.toThrow("ENOTFOUND");
  });
  // oxlint-disable-next-line eslint/no-unused-expressions
  semver.lt(nodeVersion, "20.0.0") &&
    it("fails with error code ECONNREFUSED on a live site with no registry", async () => {
      await expect(
        auditWithFullConfig(
          config({
            directory: testDirectory("npm-low"),
            levels: { low: true },
            registry: "http://localhost",
          }),
        ),
      ).rejects.toThrow("ECONNREFUSED");
    });
  it("reports summary with no vulnerabilities when critical devDependency and skip-dev is true", () => {
    const summary = report(
      reportNpmSkipDevelopment,
      config({
        directory: testDirectory("npm-skip-dev"),
        "skip-dev": true,
        "report-type": "important",
      }),
      (_summary) => _summary,
    );
    expect(summary).to.eql(summaryWithDefault());
  });
});
