import { describe, expect, it, vi } from "vitest";
import Allowlist from "../lib/allowlist.js";
import { blue } from "../lib/colors.js";
import {
  buildFailuresReport,
  partition,
  printClassifiedReport,
  printFailuresReport,
  reportAudit,
} from "../lib/common.js";
import type { ClassifiedReport, Summary } from "../lib/model.js";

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

  it("suppresses text allowlist guidance in classified report mode", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      expect(() =>
        reportAudit(
          summary({
            allowlistedModulesFound: ["lodash"],
            allowlistedAdvisoriesNotFound: ["GHSA-missing"],
            failedLevelsFound: ["high"],
            advisoriesFound: ["GHSA-rp65-9cf3-cjxr"],
            advisoryPathsFound: ["GHSA-rp65-9cf3-cjxr|pkg"],
          }),
          {
            allowlist: new Allowlist(["lodash", "GHSA-rp65-9cf3-cjxr"]),
            "show-found": true,
            "show-not-found": true,
            "output-format": "text",
            "report-type": "classified",
          },
        ),
      ).toThrow("Failed security audit due to high vulnerabilities.");
      expect(warnSpy).not.toHaveBeenCalled();
      expect(logSpy).not.toHaveBeenCalled();
    } finally {
      warnSpy.mockRestore();
      logSpy.mockRestore();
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

describe("classified report", () => {
  const report: ClassifiedReport = {
    allowed: [
      {
        id: "GHSA-allow-allow-allow",
        url: "https://github.com/advisories/GHSA-allow-allow-allow",
        severity: "moderate",
        module: "allowed",
        paths: ["allowed"],
      },
    ],
    belowThreshold: [
      {
        id: "GHSA-info-info-info",
        url: "https://github.com/advisories/GHSA-info-info-info",
        severity: "info",
        module: "info",
        paths: [],
      },
      {
        id: "GHSA-low-low-low",
        url: "https://github.com/advisories/GHSA-low-low-low",
        severity: "low",
        module: "low",
        title: "Low issue",
        paths: ["app>low", "app>low2"],
      },
    ],
    stale: {
      modules: ["old-module"],
      advisories: ["GHSA-old-old-old"],
      paths: ["GHSA-old-old-old|old"],
    },
    unallowed: [
      {
        id: "GHSA-bad-bad-bad",
        url: "https://github.com/advisories/GHSA-bad-bad-bad",
        severity: "high",
        module: "bad",
        title: "Bad issue",
        paths: ["app>bad"],
      },
    ],
    summary: { status: "vulnerabilities-found", count: 1 },
  };

  it("prints classified text output", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      printClassifiedReport(report, "text", "NPM");
      expect(logSpy.mock.calls).toEqual([
        [blue, "NPM audit report classified:"],
        [
          [
            "Unallowed vulnerabilities (1):",
            "  GHSA-bad-bad-bad (high) bad: Bad issue",
            "    path: app>bad",
            "    link: https://github.com/advisories/GHSA-bad-bad-bad",
            "",
            "Allowed vulnerabilities (1):",
            "  GHSA-allow-allow-allow (moderate) allowed",
            "    path: allowed",
            "    link: https://github.com/advisories/GHSA-allow-allow-allow",
            "",
            "Below-threshold vulnerabilities (2):",
            "  GHSA-info-info-info (info) info",
            "    paths: none",
            "    link: https://github.com/advisories/GHSA-info-info-info",
            "  GHSA-low-low-low (low) low: Low issue",
            "    paths:",
            "      app>low",
            "      app>low2",
            "    link: https://github.com/advisories/GHSA-low-low-low",
            "",
            "Stale allowlist entries (3):",
            "  modules: old-module",
            "  advisories: GHSA-old-old-old",
            "  paths: GHSA-old-old-old|old",
            "",
            "Summary: vulnerabilities-found (1)",
          ].join("\n"),
        ],
      ]);
    } finally {
      logSpy.mockRestore();
    }
  });

  it("prints classified JSON output", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      printClassifiedReport(report, "json", "NPM");
      expect(logSpy.mock.calls).toEqual([[JSON.stringify(report, undefined, 2)]]);
    } finally {
      logSpy.mockRestore();
    }
  });
});
