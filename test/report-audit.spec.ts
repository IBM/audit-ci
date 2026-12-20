import { describe, expect, it, vi } from "vitest";
import Allowlist from "../lib/allowlist.js";
import { blue } from "../lib/colors.js";
import { buildFailuresReport, partition, printFailuresReport, reportAudit } from "../lib/common.js";
import type { Summary } from "../lib/model.js";

function summary(overrides: Partial<Summary> = {}): Summary {
  return {
    allowlistedModulesFound: [],
    allowlistedAdvisoriesFound: [],
    allowlistedAdvisoriesNotFound: [],
    allowlistedPathsFound: [],
    allowlistedModulesNotFound: [],
    allowlistedPathsNotFound: [],
    failedLevelsFound: [],
    advisoriesFound: [],
    advisoryPathsFound: [],
    ...overrides,
  };
}

describe("partition", () => {
  it("splits values by predicate result", () => {
    expect(partition([1, 2, 3, 4], (n) => n % 2 === 0)).toEqual({
      truthy: [2, 4],
      falsy: [1, 3],
    });
  });
});

describe("reportAudit", () => {
  it("throws when failed severity levels are present", () => {
    expect(() =>
      reportAudit(
        summary({
          failedLevelsFound: ["high"],
          advisoriesFound: ["GHSA-hrpp-h998-j3pp"],
        }),
        {
          allowlist: new Allowlist(),
          "show-found": false,
          "show-not-found": false,
          "output-format": "json",
        },
      ),
    ).toThrow("Failed security audit due to high vulnerabilities.");
  });

  it("prints allowlist guidance in text mode", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      reportAudit(
        summary({
          allowlistedModulesFound: ["lodash"],
          allowlistedAdvisoriesFound: ["GHSA-rp65-9cf3-cjxr"],
          allowlistedModulesNotFound: ["unused-module"],
          allowlistedAdvisoriesNotFound: ["GHSA-missing"],
          allowlistedPathsNotFound: ["GHSA-path|pkg"],
          advisoryPathsFound: ["GHSA-found|pkg"],
        }),
        {
          allowlist: new Allowlist(["lodash", "GHSA-rp65-9cf3-cjxr"]),
          "show-found": true,
          "show-not-found": true,
          "output-format": "text",
        },
      );
      expect(logSpy).toHaveBeenCalled();
      expect(warnSpy).toHaveBeenCalled();
      const warnMessages = warnSpy.mock.calls.map((call) => String(call[1]));
      expect(
        warnMessages.some((message) => message.includes("Found vulnerable allowlisted modules")),
      ).toBe(true);
      expect(
        warnMessages.some((message) => message.includes("Consider not allowlisting module:")),
      ).toBe(true);
      expect(
        warnMessages.some((message) => message.includes("Consider not allowlisting advisory:")),
      ).toBe(true);
      expect(
        warnMessages.some((message) => message.includes("Consider not allowlisting path:")),
      ).toBe(true);
      expect(
        warnMessages.some((message) => message.includes("Found vulnerable advisory paths")),
      ).toBe(true);
    } finally {
      warnSpy.mockRestore();
      logSpy.mockRestore();
    }
  });

  it("uses plural allowlist guidance when multiple entries are missing", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      reportAudit(
        summary({
          allowlistedModulesNotFound: ["a", "b"],
          allowlistedAdvisoriesNotFound: ["GHSA-38f5-ghc2-fcmv", "GHSA-rp65-9cf3-cjxr"],
          allowlistedPathsNotFound: ["GHSA-38f5-ghc2-fcmv|a", "GHSA-rp65-9cf3-cjxr|b"],
        }),
        {
          allowlist: new Allowlist([]),
          "show-found": false,
          "show-not-found": true,
          "output-format": "text",
        },
      );
      const warnMessages = warnSpy.mock.calls.map((call) => String(call[1]));
      expect(warnMessages.some((message) => message.includes("modules:"))).toBe(true);
      expect(warnMessages.some((message) => message.includes("advisories:"))).toBe(true);
      expect(warnMessages.some((message) => message.includes("paths:"))).toBe(true);
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("does not repeat advisory paths in failures report mode", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      expect(() =>
        reportAudit(
          summary({
            allowlistedModulesFound: ["lodash"],
            failedLevelsFound: ["high"],
            advisoriesFound: ["GHSA-rp65-9cf3-cjxr"],
            advisoryPathsFound: ["GHSA-rp65-9cf3-cjxr|pkg"],
          }),
          {
            allowlist: new Allowlist(["lodash"]),
            "show-found": true,
            "show-not-found": false,
            "output-format": "text",
            "report-type": "failures",
          },
        ),
      ).toThrow("Failed security audit due to high vulnerabilities.");
      const warnMessages = warnSpy.mock.calls.map((call) => String(call[1]));
      expect(
        warnMessages.some((message) => message.includes("Found vulnerable allowlisted modules")),
      ).toBe(true);
      expect(
        warnMessages.some((message) => message.includes("Found vulnerable advisory paths")),
      ).toBe(false);
    } finally {
      warnSpy.mockRestore();
    }
  });
});

describe("failures report", () => {
  it("groups failing paths by advisory and ignores non-failing and malformed entries", () => {
    expect(
      buildFailuresReport(
        summary({
          failedLevelsFound: ["high"],
          advisoriesFound: [
            "GHSA-4w2v-q235-vp99",
            "GHSA-74fj-2j2h-c42q",
            "GHSA-cph5-m8f7-6c5x",
            "GHSA-none-none-none",
            "GHSA-info-info-info",
          ],
          advisoryPathsFound: [
            "GHSA-4w2v-q235-vp99|axios",
            "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
            "GHSA-74fj-2j2h-c42q|github-build>axios>follow-redirects",
            "GHSA-cph5-m8f7-6c5x|axios",
            "GHSA-cph5-m8f7-6c5x|github-build>axios",
            "GHSA-info-info-info|axios",
            "not-an-advisory-path",
          ],
        }),
        new Set([
          "GHSA-4w2v-q235-vp99",
          "GHSA-74fj-2j2h-c42q",
          "GHSA-cph5-m8f7-6c5x",
          "GHSA-none-none-none",
        ]),
      ),
    ).toEqual({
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
          paths: ["axios", "github-build>axios"],
        },
        {
          id: "GHSA-none-none-none",
          url: "https://github.com/advisories/GHSA-none-none-none",
          paths: [],
        },
      ],
      failedLevelsFound: ["high"],
    });
  });

  it("prints a labeled report in text mode and bare JSON in json mode", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const failed = summary({
      failedLevelsFound: ["moderate"],
      advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
      advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
    });
    const expected = JSON.stringify(
      {
        advisories: [
          {
            id: "GHSA-rvg8-pwq2-xj7q",
            url: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q",
            paths: ["base64url"],
          },
        ],
        failedLevelsFound: ["moderate"],
      },
      undefined,
      2,
    );
    const failingIds = new Set(["GHSA-rvg8-pwq2-xj7q"]);
    try {
      printFailuresReport(failed, "text", "NPM", failingIds);
      expect(logSpy.mock.calls).toEqual([[blue, "NPM audit report failures:"], [expected]]);

      logSpy.mockClear();
      printFailuresReport(failed, "json", "Yarn Berry", failingIds);
      expect(logSpy.mock.calls).toEqual([[expected]]);
    } finally {
      logSpy.mockRestore();
    }
  });
});
