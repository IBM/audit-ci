import path from "node:path";
import url from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  audit as auditBun,
  auditWithFullConfig as auditWithFullConfigBun,
  type BunAuditReport,
} from "../lib/bun-auditor.js";
import { yellow } from "../lib/colors.js";
import * as common from "../lib/common.js";
import { mapAuditCiConfigToAuditCiFullConfig } from "../lib/config.js";
import {
  audit as auditNpm,
  auditWithFullConfig as auditWithFullConfigNpm,
} from "../lib/npm-auditor.js";
import {
  audit as auditYarn,
  auditWithFullConfig as auditWithFullConfigYarn,
  reportClassic,
} from "../lib/yarn-auditor.js";
import untypedReportBunSeverities from "./bun-severities/bun-output.json" with { type: "json" };
import {
  config,
  readYarnBerryAuditOutput,
  readYarnClassicAuditOutput,
  summaryWithDefault,
  testDirectory,
} from "./common.js";
import reportNpmNone from "./npm-none/npm-output.json" with { type: "json" };

const reportBunSeverities = untypedReportBunSeverities as BunAuditReport;

const yarnBerryPath = path.resolve(
  path.dirname(url.fileURLToPath(import.meta.url)),
  "./yarn-2.4.0.cjs",
);
const yarnClassicPath = path.resolve(
  path.dirname(url.fileURLToPath(import.meta.url)),
  "./yarn-1.22.19.cjs",
);

describe("npm auditor integration", () => {
  it("wraps audit config and surfaces npm error responses", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out({ error: { code: 1, summary: "npm audit failed" } });
      });
    try {
      await expect(
        auditWithFullConfigNpm(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "npm",
            directory: testDirectory("npm-low"),
            low: true,
          }),
        ),
      ).rejects.toThrow("code 1: npm audit failed");
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("wraps audit config and surfaces npm message responses", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out({ message: "npm audit unavailable" });
      });
    try {
      await expect(
        auditWithFullConfigNpm(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "npm",
            directory: testDirectory("npm-low"),
            low: true,
          }),
        ),
      ).rejects.toThrow("npm audit unavailable");
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("throws when npm writes an error to stderr", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out, stderr) => {
        out(reportNpmNone);
        stderr("npm audit failed");
      });
    try {
      await expect(
        auditWithFullConfigNpm(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "npm",
            directory: testDirectory("npm-none"),
            low: true,
          }),
        ),
      ).rejects.toThrow("Invocation of npm audit failed:\nnpm audit failed");
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("exposes the audit helper", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out(reportNpmNone);
      });
    try {
      await auditNpm(
        {
          "package-manager": "npm",
          directory: testDirectory("npm-none"),
          low: true,
        },
        (summary) => summary,
      );
      expect(runProgramSpy).toHaveBeenCalled();
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("passes --production when skip-dev is enabled", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out(reportNpmNone);
      });
    try {
      await auditWithFullConfigNpm(
        mapAuditCiConfigToAuditCiFullConfig({
          "package-manager": "npm",
          directory: testDirectory("npm-none"),
          low: true,
          "skip-dev": true,
        }),
      );
      const arguments_ = runProgramSpy.mock.calls[0]?.[1] as string[] | undefined;
      expect(arguments_).toContain("--production");
    } finally {
      runProgramSpy.mockRestore();
    }
  });
});

describe("yarn auditor integration", () => {
  it("warns when no lockfile is reported for Yarn Classic output", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      reportClassic(
        [{ type: "info", data: "No lockfile found." }, ...readYarnClassicAuditOutput("yarn-1-low")],
        config({
          directory: testDirectory("yarn-1-low"),
          levels: { low: true },
          "package-manager": "yarn",
        }),
        (summary) => summary,
      );
      expect(warnSpy).toHaveBeenCalledWith(
        yellow,
        "No yarn.lock file. This does not affect auditing, but it may be a mistake.",
      );
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("uses Yarn Berry audit arguments when auditing", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out(readYarnBerryAuditOutput("yarn-2-none"));
      });
    try {
      await auditWithFullConfigYarn(
        mapAuditCiConfigToAuditCiFullConfig({
          "package-manager": "yarn",
          directory: testDirectory("yarn-2-none"),
          low: true,
          "skip-dev": true,
          "extra-args": ["--foo"],
          _yarn: yarnBerryPath,
        }),
      );
      const arguments_ = runProgramSpy.mock.calls[0]?.[1] as string[] | undefined;
      expect(arguments_).toEqual([
        "npm",
        "audit",
        "--recursive",
        "--json",
        "--all",
        "--environment",
        "production",
        "--foo",
      ]);
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("throws when Yarn writes an error event to stderr", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, ____, stderr) => {
        stderr({ type: "error", data: "yarn audit failed" });
      });
    try {
      await expect(
        auditWithFullConfigYarn(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "yarn",
            directory: testDirectory("yarn-1-low"),
            low: true,
            _yarn: yarnClassicPath,
          }),
        ),
      ).rejects.toThrow("yarn audit failed");
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("exposes the audit helper", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out(readYarnBerryAuditOutput("yarn-2-none"));
      });
    try {
      await auditYarn(
        {
          "package-manager": "yarn",
          directory: testDirectory("yarn-2-none"),
          low: true,
          _yarn: yarnBerryPath,
        },
        (summary) => summary,
      );
      expect(runProgramSpy).toHaveBeenCalled();
    } finally {
      runProgramSpy.mockRestore();
    }
  });
});

describe("bun auditor integration", () => {
  it("uses bun audit arguments when auditing", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out({});
      });
    try {
      await auditWithFullConfigBun(
        mapAuditCiConfigToAuditCiFullConfig({
          "package-manager": "bun",
          directory: testDirectory("bun-severities"),
          low: true,
          "skip-dev": true,
          registry: "https://registry.example.com",
          "extra-args": ["--foo"],
          _bun: "/custom/bun",
        }),
      );
      const command = runProgramSpy.mock.calls[0]?.[0];
      const arguments_ = runProgramSpy.mock.calls[0]?.[1] as string[] | undefined;
      expect(command).toBe("/custom/bun");
      expect(arguments_).toEqual([
        "audit",
        "--json",
        "--registry",
        "https://registry.example.com",
        "--production",
        "--foo",
      ]);
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("surfaces audit failures when the registry does not support audit", async () => {
    const runProgramSpy = vi.spyOn(common, "runProgram").mockImplementation(async () => {
      throw new Error(
        "error: POST https://registry.example.com/-/npm/v1/security/advisories/bulk - 404",
      );
    });
    try {
      await expect(
        auditWithFullConfigBun(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "bun",
            directory: testDirectory("bun-severities"),
            low: true,
          }),
        ),
      ).rejects.toThrow("security/advisories/bulk - 404");
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("fails when runProgram routes a stdout diagnostic instead of audit output", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out, err) => {
        out({});
        err("Your registry does not support audit requests");
      });
    try {
      await expect(
        auditWithFullConfigBun(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "bun",
            directory: testDirectory("bun-severities"),
            low: true,
          }),
        ),
      ).rejects.toThrow("Invocation of bun audit failed");
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("fails when bun skips packages from a scoped registry", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out, ____, rawStderr) => {
        out({});
        rawStderr?.(
          "warn: https://registry.example.com did not answer the audit request (404); skipped @scope/pkg",
        );
      });
    try {
      await expect(
        auditWithFullConfigBun(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "bun",
            directory: testDirectory("bun-severities"),
            low: true,
          }),
        ),
      ).rejects.toThrow("did not answer the audit request");
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("ignores benign stderr, such as a lockfile migration notice", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out, ____, rawStderr) => {
        out({});
        rawStderr?.("[1.2ms] migrated lockfile from package-lock.json");
      });
    try {
      await expect(
        auditWithFullConfigBun(
          mapAuditCiConfigToAuditCiFullConfig({
            "package-manager": "bun",
            directory: testDirectory("bun-severities"),
            low: true,
          }),
          (summary) => summary,
        ),
      ).resolves.toEqual(summaryWithDefault());
    } finally {
      runProgramSpy.mockRestore();
    }
  });

  it("exposes the audit helper", async () => {
    const runProgramSpy = vi
      .spyOn(common, "runProgram")
      .mockImplementation(async (_, __, ___, out) => {
        out(reportBunSeverities);
      });
    try {
      await auditBun(
        {
          "package-manager": "bun",
          directory: testDirectory("bun-severities"),
          critical: true,
        },
        (summary) => summary,
      );
      expect(runProgramSpy).toHaveBeenCalled();
    } finally {
      runProgramSpy.mockRestore();
    }
  });
});
