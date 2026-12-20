import { beforeEach, describe, expect, it, vi } from "vitest";
import * as common from "../lib/common.js";
import { auditWithFullConfig } from "../lib/yarn-auditor.js";
import { config, testDirectory } from "./common.js";

vi.mock("../lib/common.js", async (importOriginal) => ({
  ...(await importOriginal<typeof common>()),
  runProgram: vi.fn(),
}));

const yarn4TreeLine = {
  value: "minimist",
  children: {
    ID: 1_067_293,
    Issue: "Prototype Pollution in minimist",
    Severity: "high",
    URL: "https://github.com/advisories/GHSA-xvch-5gv4-984h",
    Dependents: ["minimist@1.2.5"],
  },
};

describe("yarn auditor fail-closed", () => {
  beforeEach(() => {
    vi.mocked(common.runProgram).mockReset();
  });

  it("rejects Yarn 4 tree output instead of silently passing", async () => {
    vi.mocked(common.runProgram).mockImplementation(
      async (
        _command,
        _arguments,
        _options,
        stdoutListener,
        stderrListener,
      ) => {
        // Mirror runProgram: listener errors are routed to the stderr listener.
        for (const line of [
          yarn4TreeLine,
          { metadata: { vulnerabilities: { high: 1 } } },
        ]) {
          try {
            stdoutListener(line);
          } catch (error) {
            stderrListener(error);
          }
        }
      },
    );

    await expect(
      auditWithFullConfig(
        config({
          "package-manager": "yarn",
          _yarn: testDirectory("yarn-3.7.0.cjs"),
          levels: { high: true },
        }),
        (summary) => summary,
      ),
    ).rejects.toThrow(/Yarn 4 audit output is not supported/);
  });
});
