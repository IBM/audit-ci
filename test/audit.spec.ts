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

  it.each([
    [
      "pnpm 8+ endpoint missing",
      "code ERR_PNPM_AUDIT_ENDPOINT_NOT_EXISTS: The audit endpoint (at https://registry.example.com/-/npm/v1/security/advisories/bulk) doesn't exist.",
    ],
    [
      "pnpm 5-7 endpoint error without code",
      "ERROR The audit endpoint (at https://registry.example.com/-/npm/v1/security/audits) responded with 404: Not Found",
    ],
    [
      "pnpm bad response after fetch retries",
      "code ERR_PNPM_AUDIT_BAD_RESPONSE: The audit endpoint (at https://registry.example.com/-/npm/v1/security/audits/quick) responded with 503: Service Unavailable",
    ],
    [
      "pnpm 12 transport failure",
      "ERR_PNPM_AUDIT_BAD_RESPONSE Failed to request the audit endpoint (at https://registry.example.com/-/npm/v1/security/advisories/bulk): connection refused",
    ],
    [
      "pnpm node-fetch failure",
      "FetchError: request to https://registry.example.com/-/npm/v1/security/audits failed, reason: getaddrinfo ENOTFOUND registry.example.com",
    ],
    ["pnpm undici failure", "TypeError: fetch failed"],
  ])("retries pnpm audits on %s", async (_label, message) => {
    const summary = summaryWithDefault();
    vi.mocked(pnpmAuditor.auditWithFullConfig)
      .mockRejectedValueOnce(new Error(message))
      .mockResolvedValueOnce(summary);
    await expect(audit(config({ "package-manager": "pnpm", "retry-count": 1 }))).resolves.toEqual(
      summary,
    );
    expect(vi.mocked(pnpmAuditor.auditWithFullConfig)).toHaveBeenCalledTimes(2);
  });

  it("passes pnpm endpoint failures with pass-enoaudit after retries", async () => {
    vi.mocked(pnpmAuditor.auditWithFullConfig).mockRejectedValue(
      new Error(
        "code ERR_PNPM_AUDIT_ENDPOINT_NOT_EXISTS: The audit endpoint (at https://registry.example.com/-/npm/v1/security/advisories/bulk) doesn't exist.",
      ),
    );
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      await expect(
        audit(
          config({
            "package-manager": "pnpm",
            "pass-enoaudit": true,
            "retry-count": 1,
          }),
        ),
      ).resolves.toBeUndefined();
      expect(warnSpy).toHaveBeenCalled();
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("does not retry non-registry pnpm errors", async () => {
    vi.mocked(pnpmAuditor.auditWithFullConfig).mockRejectedValue(
      new Error(
        "code ERR_PNPM_AUDIT_NO_LOCKFILE: No pnpm-lock.yaml found: Cannot audit a project without a lockfile",
      ),
    );
    await expect(audit(config({ "package-manager": "pnpm", "retry-count": 3 }))).rejects.toThrow(
      "ERR_PNPM_AUDIT_NO_LOCKFILE",
    );
    expect(vi.mocked(pnpmAuditor.auditWithFullConfig)).toHaveBeenCalledOnce();
  });
});
