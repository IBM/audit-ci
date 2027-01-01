import type { PNPMAuditReport } from "audit-types";
import * as crossSpawn from "cross-spawn";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { yellow } from "../lib/colors.js";
import * as common from "../lib/common.js";
import { audit, auditWithFullConfig, report } from "../lib/pnpm-auditor.js";
import { config as baseConfig, summaryWithDefault, testDirectory } from "./common.js";
import untypedReportPnpmNone from "./pnpm-none/pnpm-output.json" with { type: "json" };

const reportPnpmNone = untypedReportPnpmNone as PNPMAuditReport.Audit;

vi.mock("cross-spawn", async (importOriginal) => ({
  ...(await importOriginal<typeof crossSpawn>()),
  spawnSync: vi.fn(),
}));
vi.mock("../lib/common.js", async (importOriginal) => ({
  ...(await importOriginal<typeof common>()),
  runProgram: vi.fn(),
}));

function versionCommandResult(overrides: Partial<ReturnType<typeof crossSpawn.spawnSync>> = {}) {
  return { status: 0, stdout: "", stderr: "", ...overrides } as ReturnType<
    typeof crossSpawn.spawnSync
  >;
}

function config(additions: Omit<Parameters<typeof baseConfig>[0], "package-manager">) {
  return baseConfig({ ...additions, "package-manager": "pnpm" });
}

describe("pnpm auditor runtime", () => {
  beforeEach(() => {
    vi.mocked(common.runProgram).mockReset();
    vi.mocked(crossSpawn.spawnSync).mockReturnValue(versionCommandResult({ stdout: "10.0.0\n" }));
  });

  it("passes registry, skip-dev, and extra arguments to pnpm", async () => {
    vi.mocked(common.runProgram).mockImplementation(async (_command, _arguments, _options, out) => {
      out(reportPnpmNone);
    });
    const summary = await auditWithFullConfig(
      config({
        directory: testDirectory("pnpm-none"),
        registry: "https://registry.example.com",
        "skip-dev": true,
        "extra-args": ["--foo"],
        _pnpm: "/custom/pnpm",
        "report-type": "full",
        "output-format": "json",
        levels: { low: true },
      }),
      (result) => result,
    );
    expect(summary).toEqual(summaryWithDefault());
    // Version lookup uses the configured executable, not `pnpm` from $PATH.
    expect(crossSpawn.spawnSync).toHaveBeenCalledWith("/custom/pnpm", ["-v"], {
      cwd: testDirectory("pnpm-none"),
      encoding: "utf8",
    });
    expect(common.runProgram).toHaveBeenCalledWith(
      "/custom/pnpm",
      ["audit", "--json", "--registry", "https://registry.example.com", "--prod", "--foo"],
      { cwd: testDirectory("pnpm-none") },
      expect.any(Function),
      expect.any(Function),
    );
  });

  it("warns and omits the registry flag on old pnpm versions", async () => {
    vi.mocked(crossSpawn.spawnSync).mockReturnValue(versionCommandResult({ stdout: "5.3.0\n" }));
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.mocked(common.runProgram).mockImplementation(async (_command, _arguments, _options, out) => {
      out(reportPnpmNone);
    });
    try {
      await auditWithFullConfig(
        config({
          directory: testDirectory("pnpm-none"),
          registry: "https://registry.example.com",
          "report-type": "summary",
          "output-format": "json",
        }),
        (result) => result,
      );
      expect(warnSpy).toHaveBeenCalledWith(
        yellow,
        "Update PNPM to version >=5.4.0 to use the --registry flag",
      );
      const arguments_ = vi.mocked(common.runProgram).mock.calls[0]?.[1] as string[] | undefined;
      expect(arguments_).not.toContain("--registry");
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("suppresses the old pnpm registry warning when _quiet is set", async () => {
    vi.mocked(crossSpawn.spawnSync).mockReturnValue(versionCommandResult({ stdout: "5.3.0\n" }));
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.mocked(common.runProgram).mockImplementation(async (_command, _arguments, _options, out) => {
      out(reportPnpmNone);
    });
    try {
      await auditWithFullConfig(
        config({
          directory: testDirectory("pnpm-none"),
          registry: "https://registry.example.com",
          "report-type": "summary",
          "output-format": "json",
          _quiet: true,
        }),
        (result) => result,
      );
      expect(warnSpy).not.toHaveBeenCalled();
      const arguments_ = vi.mocked(common.runProgram).mock.calls[0]?.[1] as string[] | undefined;
      expect(arguments_).not.toContain("--registry");
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("surfaces version lookup failures", async () => {
    const registryConfig = config({
      directory: testDirectory("pnpm-none"),
      registry: "https://registry.example.com",
    });

    vi.mocked(crossSpawn.spawnSync).mockReturnValue(
      versionCommandResult({ error: new Error("spawn pnpm ENOENT"), status: null }),
    );
    await expect(auditWithFullConfig(registryConfig)).rejects.toThrow("spawn pnpm ENOENT");

    vi.mocked(crossSpawn.spawnSync).mockReturnValue(
      versionCommandResult({ status: 1, stderr: "boom" }),
    );
    await expect(auditWithFullConfig(registryConfig)).rejects.toThrow(
      "PNPM version lookup failed: boom",
    );
  });

  it("fails when pnpm writes an error to stderr", async () => {
    vi.mocked(common.runProgram).mockImplementation(
      async (_command, _arguments, _options, out, stderr) => {
        out(reportPnpmNone);
        stderr("pnpm audit failed");
      },
    );
    await expect(
      auditWithFullConfig(config({ directory: testDirectory("pnpm-none") })),
    ).rejects.toThrow("Invocation of pnpm audit failed:\npnpm audit failed");
  });

  it("uses a fallback message for unrecognized audit errors", async () => {
    vi.mocked(common.runProgram).mockImplementation(async (_command, _arguments, _options, out) => {
      out({ error: {} });
    });
    await expect(
      auditWithFullConfig(config({ directory: testDirectory("pnpm-none") })),
    ).rejects.toThrow("code undefined: Unknown audit error");
  });

  it("runs the public audit helper with the default reporter", async () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    vi.mocked(common.runProgram).mockImplementation(async (_command, _arguments, _options, out) => {
      out(reportPnpmNone);
    });
    try {
      const summary = await audit({
        "package-manager": "pnpm",
        directory: testDirectory("pnpm-none"),
        low: true,
      });
      expect(summary).toEqual(summaryWithDefault());
    } finally {
      logSpy.mockRestore();
    }
  });

  it("throws for an invalid report type", () => {
    expect(() =>
      report(
        reportPnpmNone,
        config({
          "report-type": "invalid" as Parameters<typeof report>[1]["report-type"],
          "output-format": "json",
        }),
        (result) => result,
      ),
    ).toThrow("Invalid report type");
  });
});
