import path from "node:path";
import url from "node:url";
import { describe, expect, it, vi } from "vitest";
import audit from "../lib/audit.js";
import { mapAuditCiConfigToAuditCiFullConfig } from "../lib/config.js";

const directory = path.dirname(url.fileURLToPath(import.meta.url));
const bunSkippedRegistry = path.resolve(directory, "bun-skipped-registry", "bun");

// The fake Bun prints a scoped-registry skip warning only to stderr, emits
// valid `{}` on stdout, and exits 0: the audit "succeeded" while packages from
// a registry without an advisory endpoint were never checked. Audit-ci must
// retry the outage like any other registry failure, then reject; `pass-enoaudit`
// must not pass it, because the rest of the audit did run. Regression for
// silent partial audits.
const base = () =>
  mapAuditCiConfigToAuditCiFullConfig({
    "package-manager": "bun",
    directory: path.resolve(directory, "bun-severities"),
    _bun: bunSkippedRegistry,
    low: true,
    "retry-count": 2,
  });

describe("Bun scoped-registry skips", () => {
  it("retries then rejects when bun cannot audit a scoped registry", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      await expect(audit(base())).rejects.toThrow("did not answer the audit request");
      // retry-count=2 => up to 3 attempts
      const retries = log.mock.calls.filter(([m]) => m === "Retrying audit...").length;
      expect(retries).toBe(2);
    } finally {
      log.mockRestore();
    }
  });

  it("does not pass with pass-enoaudit after retries", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      await expect(audit({ ...base(), "pass-enoaudit": true })).rejects.toThrow(
        "did not answer the audit request",
      );
      const retries = log.mock.calls.filter(([m]) => m === "Retrying audit...").length;
      expect(retries).toBe(2);
      expect(warn).not.toHaveBeenCalled();
    } finally {
      log.mockRestore();
      warn.mockRestore();
    }
  });
});
