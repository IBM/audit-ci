import { readFileSync } from "node:fs";
import type { YarnNpmAuditReport } from "audit-types";
import { afterEach, describe, expect, it, vi } from "vitest";
import Allowlist from "../lib/allowlist.js";
import { blue } from "../lib/colors.js";
import type * as Common from "../lib/common.js";
import { auditWithFullConfig, reportBerryTree } from "../lib/yarn-auditor.js";
import {
  MINIMUM_YARN_BERRY_TREE_REPORT_VERSION,
  yarnSupportsAudit,
  yarnUsesBerryTreeReport,
} from "../lib/yarn-version.js";
import type * as YarnVersion from "../lib/yarn-version.js";
import { config, summaryWithDefault, testDirectory } from "./common.js";

const wire = vi.hoisted(() => ({ version: "4.2.2", lines: [] as unknown[], args: [] as string[] }));
vi.mock("../lib/yarn-version.js", async (importOriginal) => ({
  ...(await importOriginal<typeof YarnVersion>()),
  getYarnVersion: () => wire.version,
}));
vi.mock("../lib/common.js", async (importOriginal) => ({
  ...(await importOriginal<typeof Common>()),
  runProgram: async (
    _exe: string,
    args: string[],
    _options: unknown,
    out: (line: unknown) => void,
  ) => {
    wire.args = args;
    for (const line of wire.lines) {
      out(line);
    }
  },
}));

const berryMessage = (type: string): YarnNpmAuditReport.Message => ({
  type: type as YarnNpmAuditReport.Message["type"],
  name: null,
  displayName: "YN0000",
  indent: "",
  data: "Done",
});

const deprecation = (value: string): YarnNpmAuditReport.AuditAdvisory => ({
  value,
  children: {
    ID: `${value} (deprecation)`,
    Issue: "This package has been deprecated.",
    Severity: "moderate",
    "Vulnerable Versions": "1.0.0",
    "Tree Versions": ["1.0.0"],
    Dependents: [`project@workspace:.`],
  },
});

function advisory(
  overrides: Partial<YarnNpmAuditReport.AuditAdvisory["children"]> = {},
  value = "glob",
): YarnNpmAuditReport.AuditAdvisory {
  return {
    value,
    children: {
      ID: 1_244_013,
      Issue: "AbortSignal cancellation bypass",
      URL: "https://github.com/advisories/GHSA-3g3m-2fjr-6pw4",
      Severity: "moderate",
      "Vulnerable Versions": "<=14.0.1",
      "Tree Versions": ["14.0.1"],
      Dependents: ["project@workspace:."],
      ...overrides,
    },
  };
}

type AuditOptions = Omit<Parameters<typeof config>[0], "package-manager" | "levels"> & {
  levels?: Partial<ReturnType<typeof config>["levels"]>;
};

function audit(options: AuditOptions = {}, lines = wire.lines) {
  wire.lines = lines;
  return auditWithFullConfig(
    config({ "package-manager": "yarn", levels: { moderate: true }, ...options }),
    (summary) => summary,
  );
}

afterEach(() => {
  wire.version = "4.2.2";
  wire.lines = [];
  wire.args = [];
  vi.restoreAllMocks();
});

describe("Yarn 4 tree-report version boundary", () => {
  it("sets the minimum tree-report version to 4.0.1", () => {
    expect(MINIMUM_YARN_BERRY_TREE_REPORT_VERSION).toBe("4.0.1");
  });

  it.each([
    // Yarn 4.0.0 and 4.0.0-rc.x emit raw registry output / Yarn 2/3-style
    // reports, not the filtered NDJSON tree. semver pre-releases sort below.
    ["4.0.0-rc.1", false],
    ["4.0.0-rc.35", false],
    ["4.0.0-rc.50", false],
    ["4.0.0-rc.51", false],
    ["4.0.0", false],
    ["3.99.0", false],
    ["4.0.1", true],
    ["4.0.2", true],
    ["4.1.0", true],
    ["4.2.2", true],
    ["4.19.0", true],
    ["4.0.0-rc.1+build", false],
    ["4.0.1-rc.1", false], // pre-release sorts below its 4.0.1 release
  ])("yarnUsesBerryTreeReport(%s) === %s", (version, expected) => {
    expect(yarnUsesBerryTreeReport(version)).toBe(expected);
  });

  it("still considers 4.0.0-rc.x audit-capable, but not tree-report", () => {
    expect(yarnSupportsAudit("4.0.0-rc.35")).toBe(true);
    expect(yarnSupportsAudit("4.0.0")).toBe(true);
    expect(yarnSupportsAudit("4.0.1")).toBe(true);
    expect(yarnSupportsAudit("4.0.0-rc.50")).toBe(true);
  });
});

describe("Yarn 4 raw registry output", () => {
  // The exact shape Yarn 4.0.0 and 4.0.0-rc.50 emit with `--json`:
  // `reportJson(C)`, the raw bulk-advisory response keyed by package name,
  // WITHOUT `children`, `versions`, `dependents`, `module_name` or `findings`.
  const rawBulk = {
    "ansi-regex": [
      {
        id: 1_094_090,
        url: "https://github.com/advisories/GHSA-93q8-gq69-wqmw",
        title: "Inefficient Regular Expression Complexity in chalk/ansi-regex",
        severity: "high",
        vulnerable_versions: ">=3.0.0 <3.0.1",
      },
    ],
  };

  it.each(["4.0.0", "4.0.0-rc.50"])(
    "rejects unknown output on %s instead of passing",
    async (version) => {
      wire.version = version;
      // version below 4.0.1 => non-tree path; unknown shape must not be dropped.
      await expect(audit({}, [rawBulk])).rejects.toThrow("cannot verify audit results");
    },
  );

  it("rejects raw output on a tree-report version instead of passing", async () => {
    wire.version = "4.0.1";
    await expect(audit({}, [rawBulk])).rejects.toThrow("cannot verify audit results");
  });

  it("tells Yarn 4.0.0 users to upgrade instead of only reporting an unknown shape", async () => {
    wire.version = "4.0.0";
    await expect(audit({}, [{}])).rejects.toThrow(/Yarn 4\.0\.1 or later is required/);
  });

  it("rejects unknown shapes on a Yarn 4 tree stream", async () => {
    await expect(audit({}, [{ something: "else" }])).rejects.toThrow("cannot verify audit results");
  });

  it("does not silently drop advisories lacking `children`", async () => {
    // A real advisory is never reduced to a bare key; `children` is required.
    await expect(audit({}, [{ value: "glob" }])).rejects.toThrow("cannot verify audit results");
  });

  it("recognizes Yarn Berry diagnostic messages interleaved with advisories", async () => {
    const summary = await audit({}, [berryMessage("warning"), advisory(), berryMessage("info")]);
    expect(summary.advisoriesFound).toEqual(["GHSA-3g3m-2fjr-6pw4"]);
  });

  it("surfaces Yarn Berry error messages as failures", async () => {
    await expect(
      audit({}, [
        { type: "error", name: null, displayName: "YN0035", indent: "", data: "Registry failed" },
      ]),
    ).rejects.toThrow("Registry failed");
  });

  it("never prints stray `undefined` lines for `metadata`", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    // Non-tree Berry path reads `metadata` from each line; `{advisories: {}}`
    // has none, so without the `printJson(undefined)` guard this prints
    // `undefined`.
    wire.version = "2.4.0";
    await audit({ "report-type": "summary" }, [{ advisories: {} }]);
    const printed = log.mock.calls.map(([l]) => l);
    expect(printed).not.toContain(undefined);
  });
});

describe("Yarn 4 severity handling", () => {
  it("counts info-severity advisories in `vulnerabilities` without failing", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const summary = await audit({ "report-type": "summary" }, [
      advisory({ Severity: "info", URL: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q" }),
    ]);
    // info is never a failing level...
    expect(summary.failedLevelsFound).toEqual([]);
    const counts = log.mock.calls
      .map(([l]) => l)
      .filter((l): l is string => typeof l === "string" && l.includes('"vulnerabilities"'))
      .map((l) => JSON.parse(l));
    expect(counts).toEqual([
      { vulnerabilities: { info: 1, low: 0, moderate: 0, high: 0, critical: 0 } },
    ]);
  });

  it("counts each known severity exactly once in `vulnerabilities`", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await audit({ "report-type": "summary" }, [
      advisory({ Severity: "moderate" }),
      advisory({
        Severity: "critical" as never,
        URL: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q",
      }),
    ]);
    const counts = log.mock.calls
      .map(([l]) => l)
      .filter((l): l is string => typeof l === "string" && l.includes('"vulnerabilities"'))
      .map((l) => JSON.parse(l));
    expect(counts).toEqual([
      { vulnerabilities: { info: 0, low: 0, moderate: 1, high: 0, critical: 1 } },
    ]);
  });

  // An advisory with an absent or unrecognized `Severity` is NOT silently
  // dropped; `Object.hasOwn` (not `in`/indexing) also blocks inherited keys
  // (`constructor`, `__proto__`, `toString`, `hasOwnProperty`, ...) from
  // matching `failingSeverities` or producing `NaN` counts.
  it.each([
    "mystery",
    "information", // NOT a real severity; `info` is (`Severity.Info === "info"`)
    "",
    undefined,
    null,
    "constructor",
    "__proto__",
    "toString",
    "hasOwnProperty",
    "valueOf",
    "MODERATE", // case-sensitive
  ])("rejects unsupported severity %j", async (severity) => {
    await expect(
      audit({ levels: { low: true, moderate: true, high: true, critical: true } }, [
        advisory({ Severity: severity as never }),
      ]),
    ).rejects.toThrow(/[Ss]everity/);
  });

  it("recognizes `info` severity (not `information`); never a failing level", async () => {
    const summary = await audit(
      { levels: { low: true, moderate: true, high: true, critical: true } },
      [advisory({ Severity: "info" })],
    );
    expect(summary.failedLevelsFound).toEqual([]);
    expect(summary.advisoriesFound).toEqual(["GHSA-3g3m-2fjr-6pw4"]);
  });
});

describe("Yarn 4 synthesized deprecations", () => {
  it.each(["left-pad", "@scope/left-pad", "har-validator"])(
    "skips synthesized `%s (deprecation)` advisories",
    async (value) => {
      expect((await audit({}, [deprecation(value)])).advisoriesFound).toEqual([]);
    },
  );

  it("does not count deprecations in vulnerability totals", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await audit({ "report-type": "summary" }, [deprecation("left-pad"), advisory()]);
    const counts = log.mock.calls
      .map(([l]) => l)
      .filter((l): l is string => typeof l === "string" && l.includes('"vulnerabilities"'))
      .map((l) => JSON.parse(l));
    expect(counts).toEqual([
      { vulnerabilities: { info: 0, low: 0, moderate: 1, high: 0, critical: 0 } },
    ]);
  });

  it("a non-deprecation advisory with no URL is NOT skipped (missing URL throws)", async () => {
    await expect(
      audit({}, [
        advisory(
          { ID: "har-validator (deprecation)", URL: undefined, Severity: "moderate" },
          "har-validator",
        ),
      ]),
    ).resolves.toMatchObject({ advisoriesFound: [] }); // ID matches deprecation pattern
    // But a real advisory missing its URL must fail closed...
    await expect(
      audit({}, [advisory({ ID: 99, URL: undefined, Severity: "moderate" }, "har-validator")]),
    ).rejects.toThrow("missing URL");
  });
});

describe("Yarn 4 advisories without a usable URL", () => {
  it("throws when a failing advisory has no URL and its module is not allowlisted", async () => {
    await expect(audit({}, [advisory({ URL: undefined })])).rejects.toThrow("missing URL");
  });

  it("throws when an info-severity advisory has no URL", async () => {
    await expect(
      audit({ levels: { moderate: true } }, [advisory({ Severity: "info", URL: undefined })]),
    ).rejects.toThrow("missing URL");
  });

  it("allows a no-URL advisory when its module is allowlisted", async () => {
    const summary = await audit({ allowlist: new Allowlist(["glob"]) }, [
      advisory({ URL: undefined }),
    ]);
    expect(summary.advisoriesFound).toEqual([]);
    expect(summary.allowlistedModulesFound).toEqual(["glob"]);
  });

  it("treats a no-URL advisory at a disabled level as dropped", async () => {
    const summary = await audit({ levels: { moderate: false } }, [advisory({ URL: undefined })]);
    expect(summary.advisoriesFound).toEqual([]);
  });
});

describe("Yarn 4 advisories with non-GitHub URLs", () => {
  // A private registry's bulk endpoint may return a `url` that is not
  // `https://github.com/advisories/GHSA-...`. The advisory still fails the
  // audit, but must not produce a `undefined` id or crash.
  const NON_GITHUB_URLS = [
    "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    "https://example.com/CVE-2021-23337", // no 5th URL segment
    "https://github.com/advisories/", // empty id segment
    "https://registry.example/npm/advisories/foo/bar",
  ];

  it.each(NON_GITHUB_URLS)("does not crash and does not emit undefined for %s", async (url) => {
    const summary = await audit({}, [
      advisory({ URL: url }),
      advisory({ URL: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q" }, "other"),
    ]);
    expect(summary.failedLevelsFound).toEqual(["moderate"]);
    expect(summary.advisoriesFound.every((id) => typeof id === "string")).toBe(true);
    expect(summary.advisoryPathsFound.every((p) => !p.startsWith("undefined|"))).toBe(true);
  });

  it("a GitHub-advisory allowlist cannot match a non-GitHub id", async () => {
    const summary = await audit({ allowlist: new Allowlist(["GHSA-3g3m-2fjr-6pw4"]) }, [
      advisory({ URL: "https://nvd.nist.gov/vuln/detail/CVE-2021-23337" }),
    ]);
    expect(summary.advisoriesFound.length).toBe(1);
    expect(summary.allowlistedAdvisoriesFound).toEqual([]);
  });
});

describe("Yarn 4 dependent locator -> advisory path mapping", () => {
  it.each([
    ["tool@npm:1.0.0", "tool>glob"],
    ["tool@npm:1.0.0+build", "tool>glob"],
    ["@scope/tool@npm:1.0.0", "@scope/tool>glob"],
    ["@scope/tool@workspace:packages/tool", "@scope/tool>glob"],
    ["tool@workspace:packages/tool", "tool>glob"],
    ["@scope/tool@workspace:packages/@scope/tool", "@scope/tool>glob"],
    ["@scope/tool@virtual:abc#npm:1.0.0", "@scope/tool>glob"],
    ["tool@virtual:abc#npm:1.0.0", "tool>glob"],
    ["tool@patch:tool@npm:1.0.0#./patch", "tool>glob"],
    ["tool@portal:../tool", "tool>glob"],
    ["tool@link:../tool", "tool>glob"],
    ["tool@file:../tool", "tool>glob"],
    ["tool@npm:other-name@1.0.0", "tool>glob"], // npm alias reference
    ["tool@git+https://github.com/example/tool.git", "tool>glob"],
    ["tool@git+https://github.com/example/tool.git#v1.0.0", "tool>glob"],
    ["tool@https://example.com/tool-1.0.0.tgz", "tool>glob"],
    ["tool", "tool>glob"], // bare name without a reference
    ["project@workspace:.", "glob"], // root workspace => no prefix
    ["@scope/project@workspace:.", "glob"], // scoped root workspace => no prefix
    ["tool@workspace:.", "glob"], // root workspace named like dependent
  ])("maps Yarn locator %s to %s", async (dependent, expectedPath) => {
    const summary = await audit({}, [
      advisory({
        Dependents: [dependent as `${string}@${string}`, dependent as `${string}@${string}`],
      }),
    ]);
    expect(summary.advisoryPathsFound).toEqual(["GHSA-3g3m-2fjr-6pw4|" + expectedPath]);
  });

  it("deduplicates and preserves multiple dependents", async () => {
    const summary = await audit({}, [
      advisory({ Dependents: ["a@npm:1.0.0", "b@npm:1.0.0", "a@npm:1.0.0"] }),
    ]);
    expect(summary.advisoryPathsFound).toEqual([
      "GHSA-3g3m-2fjr-6pw4|a>glob",
      "GHSA-3g3m-2fjr-6pw4|b>glob",
    ]);
  });

  it("falls back to the bare module name when Dependents is empty or absent", async () => {
    expect((await audit({}, [advisory({ Dependents: [] })])).advisoryPathsFound).toEqual([
      "GHSA-3g3m-2fjr-6pw4|glob",
    ]);
    expect(
      (await audit({}, [advisory({ Dependents: undefined as never })])).advisoryPathsFound,
    ).toEqual(["GHSA-3g3m-2fjr-6pw4|glob"]);
  });

  // `project@npm:1.0.0` (a real dependent, not a workspace root) => `project>glob`.
  const dep = advisory({ Dependents: ["project@npm:1.0.0"] });
  const depPath = "GHSA-3g3m-2fjr-6pw4|project>glob";

  it("supports exact path allowlisting on Yarn 4", async () => {
    expect((await audit({ allowlist: new Allowlist([depPath]) }, [dep])).advisoriesFound).toEqual(
      [],
    );
    expect(
      (await audit({ allowlist: new Allowlist([depPath]) }, [dep])).allowlistedPathsFound,
    ).toEqual([depPath]);
    // A `workspace:.` root-workspace dependent maps to a bare module name, not `project>glob`.
    expect(
      (
        await audit({ allowlist: new Allowlist([depPath]) }, [
          advisory({ Dependents: ["project@workspace:."] }),
        ])
      ).advisoriesFound.length,
    ).toBe(1);
  });

  it("supports wildcard path allowlisting on Yarn 4", async () => {
    expect(
      (await audit({ allowlist: new Allowlist(["GHSA-3g3m-2fjr-6pw4|project>*"]) }, [dep]))
        .advisoriesFound,
    ).toEqual([]);
    expect(
      (await audit({ allowlist: new Allowlist(["*|project>glob"]) }, [dep])).advisoriesFound,
    ).toEqual([]);
  });

  it("supports NSPRecord path allowlisting with expiry on Yarn 4", async () => {
    // active NSPRecord applies
    expect(
      (await audit({ allowlist: new Allowlist([{ [depPath]: { active: true } }]) }, [dep]))
        .advisoriesFound,
    ).toEqual([]);
    // `active: false` does not apply
    expect(
      (await audit({ allowlist: new Allowlist([{ [depPath]: { active: false } }]) }, [dep]))
        .advisoriesFound.length,
    ).toBe(1);
    // expired NSPRecord does not apply
    expect(
      (
        await audit(
          {
            allowlist: new Allowlist([
              { [depPath]: { active: true, expiry: "2000-01-01T00:00:00.000Z" } },
            ]),
          },
          [dep],
        )
      ).advisoriesFound.length,
    ).toBe(1);
    // active NSPRecord with future expiry applies
    expect(
      (
        await audit(
          {
            allowlist: new Allowlist([
              { [depPath]: { active: true, expiry: "2999-01-01T00:00:00.000Z" } },
            ]),
          },
          [dep],
        )
      ).advisoriesFound.length,
    ).toBe(0);
  });
});

const readNdjson = (path: string) =>
  readFileSync(path, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l) as unknown);

describe("recorded real Yarn 4.2.2 output", () => {
  it("replays a captured single-package audit (`test/yarn-4-moderate`)", () => {
    const summary = reportBerryTree(
      readNdjson(testDirectory("yarn-4-moderate/output.json")),
      config({
        directory: testDirectory("yarn-4-moderate"),
        "package-manager": "yarn",
        levels: { moderate: true },
      }),
      (s) => s,
    );
    expect(summary).toEqual(
      summaryWithDefault({
        advisoriesFound: ["GHSA-rvg8-pwq2-xj7q"],
        failedLevelsFound: ["moderate"],
        advisoryPathsFound: ["GHSA-rvg8-pwq2-xj7q|base64url"],
      }),
    );
  });

  it("replays a captured multi-workspace audit (`test/yarn-4-workspace`)", () => {
    const lines = readNdjson(testDirectory("yarn-4-workspace/output.json"));
    const summary = reportBerryTree(
      lines,
      config({
        directory: testDirectory("yarn-4-workspace"),
        "package-manager": "yarn",
        levels: { low: true, moderate: true, high: true, critical: true },
      }),
      (s) => s,
    );
    expect(summary.advisoriesFound).toEqual([
      "GHSA-28xh-wpgr-7fm8",
      "GHSA-hrpp-h998-j3pp",
      "GHSA-rvg8-pwq2-xj7q",
    ]);
    expect(summary.failedLevelsFound).toEqual(["critical", "high", "moderate"]);
    expect(summary.advisoryPathsFound).toContain(
      "GHSA-rvg8-pwq2-xj7q|audit-ci-yarn-4-workspace-moderate-vulnerability>base64url",
    );
    expect(summary.advisoryPathsFound).toContain(
      "GHSA-28xh-wpgr-7fm8|audit-ci-yarn-4-workspace-critical-vulnerability-dev>open",
    );
    expect(summary.advisoryPathsFound).toContain(
      "GHSA-hrpp-h998-j3pp|audit-ci-yarn-4-workspace-high-vulnerability>qs",
    );
  });

  it("captured workspace output has only recognized tree shapes", () => {
    for (const line of readNdjson(testDirectory("yarn-4-workspace/output.json"))) {
      expect(line).toHaveProperty("children");
    }
  });
});

describe("reportBerryTree", () => {
  it("defaults to the minimum tree-report version", () => {
    const summary = reportBerryTree(
      [advisory()],
      config({ "package-manager": "yarn", levels: { moderate: true } }),
      (s) => s,
    );
    expect(summary.advisoriesFound).toEqual(["GHSA-3g3m-2fjr-6pw4"]);
  });

  it("accepts an explicit Yarn version", () => {
    const summary = reportBerryTree(
      [advisory()],
      config({ "package-manager": "yarn", levels: { moderate: true } }),
      (s) => s,
      "4.19.0",
    );
    expect(summary.failedLevelsFound).toEqual(["moderate"]);
  });
});

describe("Yarn 4 report types", () => {
  it.each(["summary", "important"] as const)(
    "prints vulnerability counts for %s",
    async (reportType) => {
      const log = vi.spyOn(console, "log").mockImplementation(() => {});
      await audit({ "report-type": reportType }, [advisory()]);
      expect(log).toHaveBeenCalledWith(
        JSON.stringify(
          { vulnerabilities: { info: 0, low: 0, moderate: 1, high: 0, critical: 0 } },
          undefined,
          2,
        ),
      );
    },
  );

  it("does not print vulnerability counts for full", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await audit({ "report-type": "full" }, [advisory()]);
    expect(
      log.mock.calls.filter(([l]) => typeof l === "string" && l.includes('"vulnerabilities"')),
    ).toEqual([]);
  });

  it("prints only failing advisories for failures", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const summary = await audit({ "report-type": "failures" }, [advisory()]);
    expect(summary.advisoriesFound).toEqual(["GHSA-3g3m-2fjr-6pw4"]);
    expect(log.mock.calls).toEqual([
      [blue, "Yarn Berry audit report failures:"],
      [
        JSON.stringify(
          {
            advisories: [
              {
                id: "GHSA-3g3m-2fjr-6pw4",
                url: "https://github.com/advisories/GHSA-3g3m-2fjr-6pw4",
                paths: ["glob"],
              },
            ],
            failedLevelsFound: ["moderate"],
          },
          undefined,
          2,
        ),
      ],
    ]);
  });

  it("excludes info-severity advisories from the failures report", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const infoAdvisory = advisory({
      Severity: "info",
      URL: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q",
    });
    const summary = await audit({ "report-type": "failures", "output-format": "json" }, [
      advisory(),
      infoAdvisory,
    ]);
    // The summary keeps recording info advisories (pinned behavior), but the
    // failures report must only contain advisories that actually failed.
    expect(summary.advisoriesFound).toEqual(["GHSA-3g3m-2fjr-6pw4", "GHSA-rvg8-pwq2-xj7q"]);
    expect(log).toHaveBeenCalledWith(
      JSON.stringify(
        {
          advisories: [
            {
              id: "GHSA-3g3m-2fjr-6pw4",
              url: "https://github.com/advisories/GHSA-3g3m-2fjr-6pw4",
              paths: ["glob"],
            },
          ],
          failedLevelsFound: ["moderate"],
        },
        undefined,
        2,
      ),
    );

    log.mockClear();
    await audit({ "report-type": "failures", "output-format": "json" }, [infoAdvisory]);
    expect(log).toHaveBeenCalledWith(
      JSON.stringify({ advisories: [], failedLevelsFound: [] }, undefined, 2),
    );
  });
});

async function captureArgs(options: AuditOptions) {
  wire.args = [];
  await audit(options, []);
  return wire.args;
}

describe("Yarn 4 CLI argument construction", () => {
  it("always passes --recursive --json --all", async () => {
    const args = await captureArgs({});
    expect(args).toEqual(["npm", "audit", "--recursive", "--json", "--all"]);
  });

  it("maps skip-dev to --environment production", async () => {
    const args = await captureArgs({ "skip-dev": true });
    expect(args).toEqual([
      "npm",
      "audit",
      "--recursive",
      "--json",
      "--all",
      "--environment",
      "production",
    ]);
  });

  it("appends extra-args", async () => {
    const args = await captureArgs({ "extra-args": ["--no-deprecations", "--severity", "high"] });
    expect(args.slice(-3)).toEqual(["--no-deprecations", "--severity", "high"]);
  });

  it("warns and omits --registry for Yarn 4", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const args = await captureArgs({ registry: "https://example.com" });
    expect(args).not.toContain("--registry");
    expect(args).not.toContain("https://example.com");
    expect(warn).toHaveBeenCalled();
  });
});

describe("Yarn 4 real-world semantics", () => {
  // `info`-severity advisories are never a failing level (`failedLevelsFound`
  // excludes info), but `Model.process` still records them in `advisoriesFound`
  // / `advisoryPathsFound`, so output reports them as vulnerable paths without
  // failing the build. Pinned as current behavior.
  it("info-severity advisories are recorded but never fail the build", async () => {
    const summary = await audit(
      { levels: { low: true, moderate: true, high: true, critical: true } },
      [advisory({ Severity: "info", URL: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q" })],
    );
    expect(summary.failedLevelsFound).toEqual([]);
    expect(summary.advisoriesFound).toEqual(["GHSA-rvg8-pwq2-xj7q"]);
    expect(summary.advisoryPathsFound).toEqual(["GHSA-rvg8-pwq2-xj7q|glob"]);
  });

  // Real Yarn 4 emits one tree line per `name/advisory-id`, and the SAME
  // GitHub advisory can appear twice under two numeric ids / versions /
  // dependents. `vulnerabilities` counts every line; `advisoriesFound`
  // deduplicates by GitHub advisory id; `advisoryPathsFound` deduplicates
  // `GHSA|path`. Pinned as current behavior.
  it("counts every line in `vulnerabilities` but deduplicates advisories and paths", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const summary = await audit({ "report-type": "summary" }, [
      advisory({ Dependents: ["a@npm:1.0.0"], "Tree Versions": ["6.5.0"], ID: 1 }),
      advisory({ Dependents: ["b@npm:1.0.0"], "Tree Versions": ["6.10.2"], ID: 2 }),
    ]);
    expect(summary.advisoriesFound).toEqual(["GHSA-3g3m-2fjr-6pw4"]); // one GHSA id
    expect(summary.advisoryPathsFound).toEqual([
      "GHSA-3g3m-2fjr-6pw4|a>glob",
      "GHSA-3g3m-2fjr-6pw4|b>glob",
    ]);
    const counts = log.mock.calls
      .map(([l]) => l)
      .filter((l): l is string => typeof l === "string" && l.includes('"vulnerabilities"'))
      .map((l) => JSON.parse(l));
    expect(counts).toEqual([
      { vulnerabilities: { info: 0, low: 0, moderate: 2, high: 0, critical: 0 } },
    ]);
  });

  // `children.ID` (numeric or string) is informational; identity comes from
  // `children.URL`. Missing `ID` does not break processing.
  it("processes advisories with numeric, string, or missing IDs", async () => {
    const summary = await audit({}, [
      advisory({ ID: 109_6475, URL: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q" }, "a"),
      advisory({ ID: "1104123", URL: "https://github.com/advisories/GHSA-hrpp-h998-j3pp" }, "b"),
      advisory({ ID: undefined, URL: "https://github.com/advisories/GHSA-c6rq-rjc2-86v2" }, "c"),
    ]);
    expect(summary.advisoriesFound).toEqual([
      "GHSA-c6rq-rjc2-86v2",
      "GHSA-hrpp-h998-j3pp",
      "GHSA-rvg8-pwq2-xj7q",
    ]);
  });
});

describe("gitHubAdvisoryUrlToAdvisoryId minimal correctness", () => {
  // imported here to keep the Yarn-4 context together
  it("returns parts[4] only for a real GHSA id; otherwise a stable unique key", async () => {
    const { gitHubAdvisoryUrlToAdvisoryId, gitHubAdvisoryUrlToAdvisoryKey, isGitHubAdvisoryId } =
      await import("../lib/common.js");
    expect(gitHubAdvisoryUrlToAdvisoryId("https://github.com/advisories/GHSA-hrpp-h998-j3pp")).toBe(
      "GHSA-hrpp-h998-j3pp",
    );
    expect(
      gitHubAdvisoryUrlToAdvisoryId("https://nvd.nist.gov/vuln/detail/CVE-2022-24999"),
    ).toBeUndefined();
    expect(
      isGitHubAdvisoryId(
        gitHubAdvisoryUrlToAdvisoryKey("https://nvd.nist.gov/vuln/detail/CVE-2022-24999"),
      ),
    ).toBe(false);
    // no fabricated partial id ("detail"/"1234"/""): full URL fallback
    expect(gitHubAdvisoryUrlToAdvisoryKey("https://nvd.nist.gov/vuln/detail/CVE-2022-24999")).toBe(
      "https://nvd.nist.gov/vuln/detail/CVE-2022-24999",
    );
    expect(gitHubAdvisoryUrlToAdvisoryKey("https://www.npmjs.com/advisories/1234")).toBe(
      "https://www.npmjs.com/advisories/1234",
    );
    expect(gitHubAdvisoryUrlToAdvisoryKey("https://example.com/CVE-X")).toBe(
      "https://example.com/CVE-X",
    );
    expect(gitHubAdvisoryUrlToAdvisoryKey("")).toBe("");
  });

  it("does not collapse distinct non-GitHub advisories sharing URL segment 4", async () => {
    // Both `https://nvd.nist.gov/vuln/detail/CVE-A` and `.../CVE-B` have
    // segment[4]==="detail"; they must not dedup into one advisory.
    const summary = await audit({}, [
      advisory({ URL: "https://nvd.nist.gov/vuln/detail/CVE-A" }, "a"),
      advisory({ URL: "https://nvd.nist.gov/vuln/detail/CVE-B" }, "b"),
    ]);
    expect(summary.advisoriesFound).toEqual([
      "https://nvd.nist.gov/vuln/detail/CVE-A",
      "https://nvd.nist.gov/vuln/detail/CVE-B",
    ]);
    expect(summary.advisoryPathsFound).toEqual([
      "https://nvd.nist.gov/vuln/detail/CVE-A|a",
      "https://nvd.nist.gov/vuln/detail/CVE-B|b",
    ]);
    expect(summary.failedLevelsFound).toEqual(["moderate"]);
  });

  it("non-GitHub advisory is still allowlistable by module and by full-path key", async () => {
    const url = "https://nvd.nist.gov/vuln/detail/CVE-2022-24999";
    expect(
      (await audit({ allowlist: new Allowlist(["glob"]) }, [advisory({ URL: url })]))
        .advisoriesFound,
    ).toEqual([]);
    expect(
      (await audit({ allowlist: new Allowlist([`${url}|glob`]) }, [advisory({ URL: url })]))
        .advisoriesFound,
    ).toEqual([]);
    // ...but not by an invented GHSA id
    expect(
      (await audit({ allowlist: new Allowlist(["GHSA-3g3m-2fjr-6pw4"]) }, [advisory({ URL: url })]))
        .advisoriesFound.length,
    ).toBe(1);
  });
});

describe("audit output vs diagnostics disambiguation", () => {
  // A `Message`-only stream + non-zero exit must not be treated as a
  // successful audit (`runProgram` `sawAuditOutput`); covered in
  // test/run-program.spec.ts. Signal termination rejects regardless of output;
  // covered in test/run-program.spec.ts.
  it("does not mistake a package named `metadata` (raw bulk `{metadata:[advisory]}`) for audit metadata", async () => {
    // `metadata` raw-bulk package; NOT recognized Berry audit `metadata`.
    // (Yarn 4.0.0 raw `reportJson(C)` / custom registry shapes; <4.0.1 non-tree path.)
    wire.version = "2.4.0";
    const rawBulkPackageNamedMetadata = {
      metadata: [
        {
          id: 1,
          url: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q",
          title: "Out-of-bounds Read",
          severity: "high",
          vulnerable_versions: "<3.0.0",
        },
      ],
    };
    await expect(audit({}, [rawBulkPackageNamedMetadata])).rejects.toThrow(
      "cannot verify audit results",
    );
  });

  it("recognizes object-valued Berry audit `metadata`, not array/null", async () => {
    wire.version = "2.4.0";
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    // real Berry `metadata` object is recognized (not rejected)
    await audit({}, [
      {
        advisories: {},
        metadata: {
          vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0 },
          dependencies: 0,
          devDependencies: 0,
          optionalDependencies: 0,
          totalDependencies: 0,
        },
      },
    ]);
    // array-valued `metadata` is rejected
    await expect(audit({}, [{ metadata: [] }])).rejects.toThrow("cannot verify audit results");
    await expect(audit({}, [{ metadata: null }])).rejects.toThrow("cannot verify audit results");
    log.mockRestore();
  });

  it("rejects `metadata` without `advisories` instead of counting it as an audit result", async () => {
    // A truncated stream could end after metadata while claiming vulnerabilities.
    wire.version = "2.4.0";
    await expect(audit({}, [{ metadata: { vulnerabilities: { high: 1 } } }])).rejects.toThrow(
      "cannot verify audit results",
    );
  });

  // Berry `advisories` must be a non-null, non-array `AdvisoryMap`. A raw bulk
  // report for a vulnerable package NAMED `advisories` produces
  // `{ advisories: [advisory, ...] }` (array); package names are keys. Without
  // requiring a non-array object, that branch swallows it AND shadows other
  // packages' advisories, silently dropping vulnerabilities.
  it("does not mistake a package named `advisories` (raw bulk array) for a Berry `AdvisoryMap`", async () => {
    wire.version = "2.4.0";
    await expect(
      audit({ levels: { low: true, moderate: true, high: true, critical: true } }, [
        {
          advisories: [
            {
              id: 1,
              url: "https://github.com/advisories/GHSA-93q8-gq69-wqmw",
              title: "low",
              severity: "low",
              vulnerable_versions: "*",
              module_name: "advisories",
              findings: [{ version: "1", paths: ["advisories"] }],
            },
          ],
        },
        {
          somethingCritical: [
            {
              id: 2,
              url: "https://github.com/advisories/GHSA-28xh-wpgr-7fm8",
              title: "critical",
              severity: "critical",
              vulnerable_versions: "*",
            },
          ],
        },
      ]),
    ).rejects.toThrow("cannot verify audit results");
    // array-valued / null `advisories` rejected
    await expect(audit({}, [{ advisories: [] }])).rejects.toThrow("cannot verify audit results");
    await expect(audit({}, [{ advisories: null }])).rejects.toThrow("cannot verify audit results");
  });

  // A present-but-invalid `advisories` field rejects BEFORE object-valued
  // `metadata` can suppress the fail-closed check; invalid advisories must
  // not be silently skipped or let `runProgram` count this as audit output.
  it.each([
    { advisories: [{ id: 1 }], metadata: { vulnerabilities: { high: 1 } } },
    { advisories: [], metadata: { vulnerabilities: { info: 0 } } },
    { advisories: null, metadata: { vulnerabilities: { info: 0 } } },
  ])("rejects invalid `advisories` even alongside valid `metadata`: %j", async (line) => {
    wire.version = "2.4.0";
    await expect(audit({ levels: { high: true } }, [line])).rejects.toThrow(
      "cannot verify audit results",
    );
  });

  it("recognizes object-valued Berry `advisories` (`AdvisoryMap`)", async () => {
    wire.version = "2.4.0";
    const summary = await audit({ levels: { moderate: true } }, [
      {
        advisories: {
          "GHSA-rvg8-pwq2-xj7q": {
            id: 1,
            url: "https://github.com/advisories/GHSA-rvg8-pwq2-xj7q",
            title: "x",
            severity: "moderate",
            vulnerable_versions: "*",
            module_name: "base64url",
            findings: [{ version: "2.0.0", paths: ["base64url"] }],
          },
        },
        metadata: {},
      },
    ]);
    expect(summary.advisoriesFound).toEqual(["GHSA-rvg8-pwq2-xj7q"]);
  });
});
