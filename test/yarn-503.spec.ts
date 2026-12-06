import path from "node:path";
import url from "node:url";
import { describe, expect, it, vi } from "vitest";
import audit from "../lib/audit.js";
import { mapAuditCiConfigToAuditCiFullConfig } from "../lib/config.js";

const directory = path.dirname(url.fileURLToPath(import.meta.url));
const yarn503 = path.resolve(directory, "yarn-503", "yarn");

// The fake Yarn prints `Request failed "503 Service Unavailable"` only to
// stderr, emits no parseable stdout, and exits non-zero. Audit-ci must not
// silently pass; it retries `503 Service Unavailable` and then either fails or
// (with `pass-enoaudit`) passes loudly. Regression for silent audit failure.
const base = () =>
  mapAuditCiConfigToAuditCiFullConfig({
    "package-manager": "yarn",
    directory: path.resolve(directory, "yarn-4-critical"),
    _yarn: yarn503,
    low: true,
    "retry-count": 2,
  });

describe("Yarn 503 registry failure", () => {
  it("retries then rejects when the audit cannot run", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      await expect(audit(base())).rejects.toThrow("503 Service Unavailable");
      // retry-count=2 => up to 3 attempts
      const retries = log.mock.calls.filter(([m]) => m === "Retrying audit...").length;
      expect(retries).toBe(2);
    } finally {
      log.mockRestore();
    }
  });

  it("passes loudly with pass-enoaudit after retries", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const result = await audit({ ...base(), "pass-enoaudit": true });
      expect(result).toBeUndefined();
      expect(warn).toHaveBeenCalled();
      expect(log.mock.calls.filter(([m]) => m === "Retrying audit...").length).toBe(2);
    } finally {
      log.mockRestore();
      warn.mockRestore();
    }
  });
});
