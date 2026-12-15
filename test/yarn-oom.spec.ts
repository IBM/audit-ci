import path from "node:path";
import url from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import audit from "../lib/audit.js";
import { mapAuditCiConfigToAuditCiFullConfig } from "../lib/config.js";

const directory = path.dirname(url.fileURLToPath(import.meta.url));
const yarnOom = path.resolve(directory, "yarn-oom", "yarn");

// Yarn Classic 1.22 runs out of memory on audits with many advisories (#190).
// The crash dump must fail the audit: previously the audit could pass either
// because parseable advisories were emitted before the crash (#103) or because
// the freed memory dump broke the JSON stream into an unhandled error.
function base() {
  return mapAuditCiConfigToAuditCiFullConfig({
    "package-manager": "yarn",
    directory: path.resolve(directory, "yarn-1-critical"),
    _yarn: yarnOom,
  });
}

afterEach(() => {
  delete process.env.AUDIT_CI_FAKE_OOM;
});

describe("Yarn Classic heap exhaustion", () => {
  it("fails when the heap dump follows parseable advisory output", async () => {
    await expect(audit(base())).rejects.toThrow("heap out of memory");
  });

  it("fails when the heap dump replaces the audit output on stdout", async () => {
    process.env.AUDIT_CI_FAKE_OOM = "stdout";
    await expect(audit(base())).rejects.toThrow("Last few GCs");
  });
});
