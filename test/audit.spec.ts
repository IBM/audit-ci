import { beforeEach, describe, expect, it, vi } from "vitest";
import audit from "../lib/audit.js";
import * as bunAuditor from "../lib/bun-auditor.js";
import type { AuditCiFullConfig } from "../lib/config.js";
import * as npmAuditor from "../lib/npm-auditor.js";
import * as pnpmAuditor from "../lib/pnpm-auditor.js";
import * as yarnAuditor from "../lib/yarn-auditor.js";
import { config, summaryWithDefault } from "./common.js";

vi.mock("../lib/bun-auditor.js", async (importOriginal) => ({
  ...(await importOriginal<typeof bunAuditor>()),
  auditWithFullConfig: vi.fn(),
}));
vi.mock("../lib/npm-auditor.js", () => ({ auditWithFullConfig: vi.fn() }));
vi.mock("../lib/pnpm-auditor.js", () => ({ auditWithFullConfig: vi.fn() }));
vi.mock("../lib/yarn-auditor.js", () => ({ auditWithFullConfig: vi.fn() }));

const auditors = [
  ["npm", npmAuditor],
  ["pnpm", pnpmAuditor],
  ["yarn", yarnAuditor],
  ["bun", bunAuditor],
] as const;

describe("audit dispatcher", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it.each(auditors)(
    "dispatches %s audits and returns the summary",
    async (packageManager, auditor) => {
      const summary = summaryWithDefault();
      vi.mocked(auditor.auditWithFullConfig).mockResolvedValue(summary);
      await expect(audit(config({ "package-manager": packageManager }))).resolves.toEqual(summary);
      expect(auditor.auditWithFullConfig).toHaveBeenCalledOnce();
    },
  );

  it("rejects for an invalid package manager", async () => {
    await expect(
      audit(config({ "package-manager": "invalid" as AuditCiFullConfig["package-manager"] })),
    ).rejects.toThrow("Invalid package manager: invalid");
  });

  it("rethrows non-Error failures without retrying", async () => {
    vi.mocked(yarnAuditor.auditWithFullConfig).mockRejectedValue("boom");
    await expect(audit(config({ "package-manager": "yarn" }))).rejects.toBe("boom");
  });

  it("suppresses retry and pass-enoaudit messages when _quiet is set", async () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.mocked(npmAuditor.auditWithFullConfig).mockRejectedValue(
      new Error("registry does not support audit"),
    );
    try {
      await expect(
        audit(
          config({
            "package-manager": "npm",
            "retry-count": 0,
            "pass-enoaudit": true,
            "output-format": "text",
            _quiet: true,
          }),
        ),
      ).resolves.toBeUndefined();
      expect(logSpy).not.toHaveBeenCalled();
      expect(warnSpy).not.toHaveBeenCalled();
    } finally {
      logSpy.mockRestore();
      warnSpy.mockRestore();
    }
  });

  it("retries a retryable failure without text logging in json mode", async () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const summary = summaryWithDefault();
    vi.mocked(npmAuditor.auditWithFullConfig)
      .mockRejectedValueOnce(new Error("registry does not support audit"))
      .mockResolvedValueOnce(summary);
    try {
      await expect(
        audit(
          config({
            "package-manager": "npm",
            "retry-count": 1,
            "output-format": "json",
          }),
        ),
      ).resolves.toEqual(summary);
      expect(vi.mocked(npmAuditor.auditWithFullConfig)).toHaveBeenCalledTimes(2);
      expect(logSpy).not.toHaveBeenCalled();
    } finally {
      logSpy.mockRestore();
    }
  });
});
