import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runAuditCi } from "../lib/audit-ci.js";
import audit from "../lib/audit.js";
import { green, red } from "../lib/colors.js";
import * as config from "../lib/config.js";
import * as sync from "../lib/sync.js";
import { config as baseConfig } from "./common.js";

vi.mock("../lib/audit.js", () => ({ default: vi.fn() }));
vi.mock("../lib/config.js", () => ({ runCliCommand: vi.fn() }));
vi.mock("../lib/sync.js", () => ({ printSyncResult: vi.fn(), syncConfigFile: vi.fn() }));

const originalExitCode = process.exitCode;

function auditAction(cliConfig: ReturnType<typeof baseConfig>) {
  return { command: "audit" as const, config: cliConfig };
}

describe("runAuditCi", () => {
  beforeEach(() => {
    vi.mocked(config.runCliCommand).mockReset();
    vi.mocked(audit).mockReset();
    vi.mocked(sync.syncConfigFile).mockReset();
    vi.mocked(sync.printSyncResult).mockReset();
    process.exitCode = undefined;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    process.exitCode = originalExitCode;
  });

  it("returns without auditing when --help or --version handled the CLI", async () => {
    vi.mocked(config.runCliCommand).mockResolvedValue(undefined);
    await expect(runAuditCi()).resolves.toBeUndefined();
    expect(audit).not.toHaveBeenCalled();
  });

  it("prints CLI config errors and sets exitCode instead of rejecting", async () => {
    vi.mocked(config.runCliCommand).mockRejectedValue(new Error("requires a config file"));
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    await expect(runAuditCi()).resolves.toBeUndefined();
    expect(errorSpy).toHaveBeenNthCalledWith(1, red, "requires a config file");
    expect(errorSpy).toHaveBeenNthCalledWith(2, red, "Exiting...");
    expect(process.exitCode).toBe(1);
  });

  it("prints a pass message in text output on success", async () => {
    const cliConfig = baseConfig({
      "package-manager": "npm",
      "output-format": "text",
    });
    vi.mocked(config.runCliCommand).mockResolvedValue(auditAction(cliConfig));
    vi.mocked(audit).mockResolvedValue(undefined);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    await runAuditCi();
    expect(audit).toHaveBeenCalledWith(cliConfig);
    expect(logSpy).toHaveBeenCalledWith(green, "Passed npm security audit.");
    expect(process.exitCode).toBeUndefined();
  });

  it("stays silent in json output on success", async () => {
    const cliConfig = baseConfig({
      "package-manager": "npm",
      "output-format": "json",
    });
    vi.mocked(config.runCliCommand).mockResolvedValue(auditAction(cliConfig));
    vi.mocked(audit).mockResolvedValue(undefined);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    await runAuditCi();
    expect(audit).toHaveBeenCalledWith(cliConfig);
    expect(logSpy).not.toHaveBeenCalled();
    expect(process.exitCode).toBeUndefined();
  });

  it("dispatches sync and prints its result", async () => {
    const cliConfig = baseConfig({
      "package-manager": "npm",
      "output-format": "text",
    });
    const action = {
      command: "sync" as const,
      configPath: "/tmp/audit-ci.json",
      config: cliConfig,
      rawConfig: {},
      rawText: "{}",
    };
    const result = {
      added: [{ id: "GHSA-new-new-new", url: "https://example.com", paths: ["pkg"] }],
      removed: { modules: [], advisories: [], paths: [] },
      skipped: [],
    };
    vi.mocked(config.runCliCommand).mockResolvedValue(action);
    vi.mocked(sync.syncConfigFile).mockResolvedValue(result);

    await runAuditCi();

    expect(audit).not.toHaveBeenCalled();
    expect(sync.syncConfigFile).toHaveBeenCalledWith(action);
    expect(sync.printSyncResult).toHaveBeenCalledWith(result, "text");
    expect(process.exitCode).toBeUndefined();
  });

  it("prints an Error message and sets exitCode on failure in text output", async () => {
    vi.mocked(config.runCliCommand).mockResolvedValue(
      auditAction(baseConfig({ "package-manager": "pnpm", "output-format": "text" })),
    );
    vi.mocked(audit).mockRejectedValue(new Error("audit failed"));
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    await runAuditCi();
    expect(errorSpy).toHaveBeenNthCalledWith(1, red, "audit failed");
    expect(errorSpy).toHaveBeenNthCalledWith(2, red, "Exiting...");
    expect(process.exitCode).toBe(1);
  });

  it("prints a non-Error failure value in text output", async () => {
    vi.mocked(config.runCliCommand).mockResolvedValue(
      auditAction(baseConfig({ "package-manager": "yarn", "output-format": "text" })),
    );
    vi.mocked(audit).mockRejectedValue("raw failure");
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    await runAuditCi();
    expect(errorSpy).toHaveBeenNthCalledWith(1, red, "raw failure");
    expect(errorSpy).toHaveBeenNthCalledWith(2, red, "Exiting...");
    expect(process.exitCode).toBe(1);
  });

  it("stays silent on failure in json output but sets exitCode", async () => {
    vi.mocked(config.runCliCommand).mockResolvedValue(
      auditAction(baseConfig({ "package-manager": "bun", "output-format": "json" })),
    );
    vi.mocked(audit).mockRejectedValue(new Error("audit failed"));
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    await runAuditCi();
    expect(errorSpy).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(1);
  });
});
