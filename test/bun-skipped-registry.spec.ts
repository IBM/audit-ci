import path from "node:path";
import url from "node:url";
import { describe, expect, it } from "vitest";
import audit from "../lib/audit.js";
import { mapAuditCiConfigToAuditCiFullConfig } from "../lib/config.js";

const directory = path.dirname(url.fileURLToPath(import.meta.url));
const bunSkippedRegistry = path.resolve(directory, "bun-skipped-registry", "bun");

// The fake Bun prints a scoped-registry skip warning only to stderr, emits
// valid `{}` on stdout, and exits 0: the audit "succeeded" while packages from
// a registry without an advisory endpoint were never checked. Audit-ci must
// reject, and `pass-enoaudit` must not apply, because the rest of the audit
// did run. Regression for silent partial audits.
const base = () =>
  mapAuditCiConfigToAuditCiFullConfig({
    "package-manager": "bun",
    directory: path.resolve(directory, "bun-severities"),
    _bun: bunSkippedRegistry,
    low: true,
    "retry-count": 2,
  });

describe("Bun scoped-registry skips", () => {
  it("rejects when bun cannot audit a scoped registry", async () => {
    await expect(audit(base())).rejects.toThrow("did not answer the audit request");
  });

  it("does not pass with pass-enoaudit", async () => {
    await expect(audit({ ...base(), "pass-enoaudit": true })).rejects.toThrow(
      "did not answer the audit request",
    );
  });
});
