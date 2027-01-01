import { type NPMAuditReportV2, type PNPMAuditReport } from "audit-types";
import { describe, expect, it } from "vitest";
import Allowlist from "../lib/allowlist.js";
import { mapAuditCiConfigToAuditCiFullConfig } from "../lib/config.js";
import { Allowlist as ExportedAllowlist } from "../lib/index.js";
import Model, { type Summary } from "../lib/model.js";
import { summaryWithDefault } from "./common.js";

function config(additions: any) {
  return { ...additions };
}

const layerName = (layer: number, side: number) => `l${layer}s${side}`;
const layerNames = (layer: number) => [layerName(layer, 0), layerName(layer, 1)];

describe("Model", () => {
  it("reports a finding after a numeric epoch exception expires", () => {
    const allowlist = [{ axios: { active: true, expiry: 0 } }];
    const publicAllowlist = new ExportedAllowlist(allowlist);
    const fullConfig = mapAuditCiConfigToAuditCiFullConfig({
      "package-manager": "npm",
      high: true,
      allowlist,
    });
    const advisoryId = "GHSA-42xw-2xvc-qx8m";
    const summary = new Model(fullConfig).load({
      advisories: {
        [advisoryId]: {
          id: 1,
          github_advisory_id: advisoryId,
          module_name: "axios",
          severity: "high",
          url: `https://github.com/advisories/${advisoryId}`,
          findings: [{ paths: ["axios"] }],
        },
      },
    });

    expect({
      publicModules: publicAllowlist.modules,
      configuredModules: fullConfig.allowlist.modules,
      summary,
    }).toEqual({
      publicModules: [],
      configuredModules: [],
      summary: summaryWithDefault({
        advisoriesFound: [advisoryId],
        failedLevelsFound: ["high"],
        advisoryPathsFound: [`${advisoryId}|axios`],
      }),
    });
  });

  it.each([undefined, null])(
    "processes modern pnpm advisories with patched_versions=%s",
    (patchedVersions) => {
      const advisory = {
        id: 1244013,
        title: "AbortSignal cancellation bypass",
        module_name: "glob",
        severity: "moderate",
        vulnerable_versions: "<=14.0.1",
        github_advisory_id: "GHSA-3g3m-2fjr-6pw4",
        url: "https://github.com/advisories/GHSA-3g3m-2fjr-6pw4",
        cwe: "CWE-400",
        patched_versions: patchedVersions,
        patched_versions_unpublished: true,
        findings: [
          { version: "14.0.1", paths: [".>tool>glob"], dev: true, optional: false, bundled: false },
        ],
      } satisfies PNPMAuditReport.CurrentAdvisory;
      const model = new Model({
        levels: { low: true, moderate: true, high: true, critical: true },
        allowlist: new Allowlist(),
      });
      expect(model.load({ advisories: { "1244013": advisory } })).to.eql(
        summaryWithDefault({
          advisoriesFound: ["GHSA-3g3m-2fjr-6pw4"],
          failedLevelsFound: ["moderate"],
          advisoryPathsFound: ["GHSA-3g3m-2fjr-6pw4|tool>glob"],
        }),
      );
    },
  );
  it.each([undefined, "", "GHSA-3g3m-2fjr-6pw4"])(
    "normalizes an advisory before matching its allowlist (id: %s)",
    (githubAdvisoryId) => {
      const model = new Model({
        levels: { critical: true, high: true, moderate: true, low: true },
        allowlist: new Allowlist(["GHSA-3g3m-2fjr-6pw4"]),
      });
      model.process({
        id: 1244013,
        github_advisory_id: githubAdvisoryId,
        module_name: "glob",
        severity: "moderate",
        url: "https://github.com/advisories/GHSA-3g3m-2fjr-6pw4",
        findings: [{ paths: ["glob"] }],
      });
      expect(model.getSummary()).to.eql(
        summaryWithDefault({
          allowlistedAdvisoriesFound: ["GHSA-3g3m-2fjr-6pw4"],
        }),
      );
    },
  );

  it("does not support number parameters for Allowlist", () => {
    expect(
      () =>
        new Model({
          // @ts-expect-error -- testing invalid input
          allowlist: new Allowlist([123]),
          levels: {
            low: true,
            moderate: true,
            high: true,
            critical: true,
          },
        }),
    ).to.throw(
      "Unsupported number as allowlist. Perform codemod to update config to use GitHub advisory as identifiers: https://github.com/quinnturner/audit-ci-codemod with `npx @quinnturner/audit-ci-codemod`. See also: https://github.com/IBM/audit-ci/pull/217",
    );
  });

  it("rejects misspelled severity levels", () => {
    expect(() => new Model(config({ levels: { critical_: true } }))).to.throw(
      "Unsupported severity levels found: critical_",
    );
    expect(() => new Model(config({ levels: { Low: true, hgih: true, mdrate: true } }))).to.throw(
      "Unsupported severity levels found: Low, hgih, mdrate",
    );
    expect(
      () =>
        new Model(
          config({
            levels: { mdrate: true, critical: true, hgih: true, low: true },
          }),
        ),
    ).to.throw("Unsupported severity levels found: hgih, mdrate");
  });

  it("returns an empty summary for an empty audit output", () => {
    const model = new Model({
      levels: { critical: true, low: true, high: true, moderate: true },
      allowlist: new Allowlist(),
    });

    const parsedAuditOutput = {
      advisories: {},
    };

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(summaryWithDefault());
  });

  it.each([false, true])("allowlists mixed npm via arrays (reversed: %s)", (reverseVia) => {
    const globPath = "GHSA-3g3m-2fjr-6pw4|ts-json-schema-generator>glob";
    const minimatchPath = "GHSA-g3hv-75wg-m249|ts-json-schema-generator>glob>minimatch";
    const model = new Model({
      levels: { critical: true, high: true, moderate: true, low: true },
      allowlist: Allowlist.mapConfigToAllowlist({
        allowlist: [
          {
            [globPath]: { active: true, expiry: "" },
            [minimatchPath]: { active: true, expiry: "" },
          },
        ],
      }),
    });

    const report = {
      vulnerabilities: {
        glob: {
          name: "glob",
          isDirect: false,
          via: [
            {
              source: 1244013,
              name: "glob",
              dependency: "glob",
              title: "AbortSignal cancellation bypass",
              url: "https://github.com/advisories/GHSA-3g3m-2fjr-6pw4",
              severity: "moderate",
              range: ">=9.0.0 <=14.0.1",
            },
            "minimatch",
          ],
          effects: ["ts-json-schema-generator"],
        },
        minimatch: {
          name: "minimatch",
          isDirect: false,
          via: [
            {
              source: 1244623,
              name: "minimatch",
              dependency: "minimatch",
              title: "Denial of service via globparts amplification",
              url: "https://github.com/advisories/GHSA-g3hv-75wg-m249",
              severity: "moderate",
              range: ">=7.0.0 <11.0.1",
            },
          ],
          effects: ["glob"],
        },
        "ts-json-schema-generator": {
          name: "ts-json-schema-generator",
          isDirect: true,
          via: ["glob"],
          effects: [],
        },
      },
    } satisfies Parameters<Model["load"]>[0];
    if (reverseVia) {
      report.vulnerabilities.glob.via.reverse();
    }
    const summary = model.load(report);

    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: [globPath, minimatchPath],
      }),
    );
  });

  it("compute a summary", () => {
    const model = new Model({
      levels: { low: true, high: true, moderate: true, critical: true },
      allowlist: new Allowlist(),
    });

    const parsedAuditOutput = {
      advisories: {
        1_066_786: {
          id: 1_066_786,
          title: "Command Injection",
          module_name: "open",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-28xh-wpgr-7fm8",
          findings: [{ paths: ["open"] }],
        },
      },
    } satisfies Parameters<typeof model.load>[0];

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-28xh-wpgr-7fm8"],
        advisoryPathsFound: ["GHSA-28xh-wpgr-7fm8|open"],
      }),
    );
  });

  it.each([
    { name: "no paths", findings: [{ paths: [] }], allowlist: [] },
    { name: "no findings", findings: [], allowlist: [] },
    {
      name: "one allowlisted path and one finding without paths",
      findings: [{ paths: ["app>axios"] }, { paths: [] }],
      allowlist: ["GHSA-42xw-2xvc-qx8m|app>axios"],
    },
  ])("fails for an advisory with $name", ({ findings, allowlist }) => {
    const advisoryId = "GHSA-42xw-2xvc-qx8m";
    const summary = new Model({
      levels: { low: false, moderate: false, high: true, critical: true },
      allowlist: new Allowlist(allowlist),
    }).load({
      advisories: {
        1: {
          id: 1,
          github_advisory_id: advisoryId,
          module_name: "axios",
          severity: "high",
          url: `https://github.com/advisories/${advisoryId}`,
          findings,
        },
      },
    });

    expect(summary).toEqual(
      summaryWithDefault({
        advisoriesFound: [advisoryId],
        failedLevelsFound: ["high"],
        advisoryPathsFound: [`${advisoryId}|axios`],
        allowlistedPathsFound: allowlist,
      }),
    );
  });

  it.each(["axios", "GHSA-42xw-2xvc-qx8m", "GHSA-42xw-2xvc-qx8m|axios", "GHSA-42xw-2xvc-qx8m|*"])(
    "allowlists an advisory without paths by %s",
    (allowlisted) => {
      const summary = new Model({
        levels: { low: false, moderate: false, high: true, critical: true },
        allowlist: new Allowlist([allowlisted]),
      }).load({
        advisories: {
          1: {
            id: 1,
            github_advisory_id: "GHSA-42xw-2xvc-qx8m",
            module_name: "axios",
            severity: "high",
            url: "https://github.com/advisories/GHSA-42xw-2xvc-qx8m",
            findings: [{ paths: [] }],
          },
        },
      });

      expect(summary.failedLevelsFound).toEqual([]);
    },
  );

  it("ignores severities that are set to false", () => {
    const model = new Model({
      levels: { critical: true, low: true, high: false, moderate: false },
      allowlist: new Allowlist(),
    });

    const parsedAuditOutput = {
      advisories: {
        "GHSA-a-a-a": {
          id: 1,
          module_name: "M_A",
          github_advisory_id: "GHSA-a-a-a",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-a",
          findings: [{ paths: ["M_A"] }],
        },
        "GHSA-a-a-b": {
          id: 2,
          module_name: "M_B",
          github_advisory_id: "GHSA-a-a-b",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-b",
          findings: [{ paths: ["M_B"] }],
        },
        "GHSA-a-a-c": {
          id: 3,
          module_name: "M_C",
          github_advisory_id: "GHSA-a-a-c",
          severity: "moderate",
          url: "https://github.com/advisories/GHSA-a-a-c",
          findings: [{ paths: ["M_C"] }],
        },
        "GHSA-a-a-d": {
          id: 4,
          module_name: "M_D",
          github_advisory_id: "GHSA-a-a-d",
          severity: "high",
          url: "https://github.com/advisories/GHSA-a-a-d",
          findings: [{ paths: ["M_D"] }],
        },
        "GHSA-a-a-e": {
          id: 5,
          module_name: "M_E",
          github_advisory_id: "GHSA-a-a-e",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-e",
          findings: [{ paths: ["M_E"] }],
        },
        "GHSA-a-a-f": {
          id: 6,
          module_name: "M_F",
          github_advisory_id: "GHSA-a-a-f",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-f",
          findings: [{ paths: ["M_F"] }],
        },
        "GHSA-a-a-g": {
          id: 7,
          module_name: "M_G",
          github_advisory_id: "GHSA-a-a-g",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-g",
          findings: [{ paths: ["M_G"] }],
        },
      },
    } satisfies Parameters<typeof model.load>[0];

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical", "low"],
        advisoriesFound: ["GHSA-a-a-a", "GHSA-a-a-b", "GHSA-a-a-e", "GHSA-a-a-f", "GHSA-a-a-g"],
        advisoryPathsFound: [
          "GHSA-a-a-a|M_A",
          "GHSA-a-a-b|M_B",
          "GHSA-a-a-e|M_E",
          "GHSA-a-a-f|M_F",
          "GHSA-a-a-g|M_G",
        ],
      }),
    );
  });

  it("ignores allowlisted modules", () => {
    const model = new Model({
      levels: { critical: true, low: true, high: true, moderate: true },
      allowlist: new Allowlist(["M_A", "M_D"]),
    });

    const parsedAuditOutput = {
      advisories: {
        "GHSA-a-a-a": {
          id: 1,
          module_name: "M_A",
          github_advisory_id: "GHSA-a-a-a",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-a",
          findings: [{ paths: ["M_A"] }],
        },
        "GHSA-a-a-b": {
          id: 2,
          module_name: "M_B",
          github_advisory_id: "GHSA-a-a-b",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-b",
          findings: [{ paths: ["M_B"] }],
        },
        "GHSA-a-a-c": {
          id: 3,
          module_name: "M_C",
          github_advisory_id: "GHSA-a-a-c",
          severity: "moderate",
          url: "https://github.com/advisories/GHSA-a-a-c",
          findings: [{ paths: ["M_C"] }],
        },
        "GHSA-a-a-d": {
          id: 4,
          module_name: "M_D",
          github_advisory_id: "GHSA-a-a-d",
          severity: "high",
          url: "https://github.com/advisories/GHSA-a-a-d",
          findings: [{ paths: ["M_D"] }],
        },
        "GHSA-a-a-e": {
          id: 5,
          module_name: "M_E",
          github_advisory_id: "GHSA-a-a-e",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-e",
          findings: [{ paths: ["M_E"] }],
        },
        "GHSA-a-a-f": {
          id: 6,
          module_name: "M_F",
          github_advisory_id: "GHSA-a-a-f",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-f",
          findings: [{ paths: ["M_F"] }],
        },
        "GHSA-a-a-g": {
          id: 7,
          module_name: "M_G",
          github_advisory_id: "GHSA-a-a-g",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-g",
          findings: [{ paths: ["M_G"] }],
        },
      },
    } satisfies Parameters<typeof model.load>[0];

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedModulesFound: ["M_A", "M_D"],
        failedLevelsFound: ["critical", "low", "moderate"],
        advisoriesFound: ["GHSA-a-a-b", "GHSA-a-a-c", "GHSA-a-a-e", "GHSA-a-a-f", "GHSA-a-a-g"],
        advisoryPathsFound: [
          "GHSA-a-a-b|M_B",
          "GHSA-a-a-c|M_C",
          "GHSA-a-a-e|M_E",
          "GHSA-a-a-f|M_F",
          "GHSA-a-a-g|M_G",
        ],
      }),
    );
  });

  it("ignores allowlisted advisory IDs", () => {
    const model = new Model({
      levels: { critical: true, low: true, high: true, moderate: true },
      allowlist: new Allowlist(["GHSA-a-a-b", "GHSA-a-a-c", "GHSA-a-a-f"]),
    });

    const parsedAuditOutput = {
      advisories: {
        1: {
          id: 1,
          title: "A",
          module_name: "M_A",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-a",
          findings: [{ paths: ["M_A"] }],
        },
        2: {
          id: 2,
          title: "B",
          module_name: "M_B",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-b",
          findings: [{ paths: ["M_B"] }],
        },
        3: {
          id: 3,
          title: "C",
          module_name: "M_C",
          severity: "moderate",
          url: "https://github.com/advisories/GHSA-a-a-c",
          findings: [{ paths: ["M_C"] }],
        },
        4: {
          id: 4,
          title: "D",
          module_name: "M_D",
          severity: "high",
          url: "https://github.com/advisories/GHSA-a-a-d",
          findings: [{ paths: ["M_D"] }],
        },
        5: {
          id: 5,
          title: "E",
          module_name: "M_E",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-e",
          findings: [{ paths: ["M_E"] }],
        },
        6: {
          id: 6,
          title: "F",
          module_name: "M_F",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-f",
          findings: [{ paths: ["M_F_1"] }],
        },
        7: {
          id: 6,
          title: "F",
          module_name: "M_F",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-f",
          findings: [{ paths: ["M_F_2"] }],
        },
        8: {
          id: 7,
          title: "G",
          module_name: "M_G",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-g",
          findings: [{ paths: ["M_G"] }],
        },
      },
    } satisfies Parameters<typeof model.load>[0];

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(
      summaryWithDefault({
        allowlistedAdvisoriesFound: ["GHSA-a-a-b", "GHSA-a-a-c", "GHSA-a-a-f"],
        failedLevelsFound: ["critical", "high", "low"],
        advisoriesFound: ["GHSA-a-a-a", "GHSA-a-a-d", "GHSA-a-a-e", "GHSA-a-a-g"],
        advisoryPathsFound: [
          "GHSA-a-a-a|M_A",
          "GHSA-a-a-d|M_D",
          "GHSA-a-a-e|M_E",
          "GHSA-a-a-g|M_G",
        ],
      }),
    );
  });

  it("sorts the failedLevelsFound field", () => {
    const model = new Model({
      levels: { low: true, high: true, moderate: true, critical: true },
      allowlist: new Allowlist(),
    });

    const parsedAuditOutput = {
      advisories: {
        1: {
          id: 1,
          title: "A",
          module_name: "M_A",
          severity: "low",
          url: "https://github.com/advisories/GHSA-a-a-a",
          findings: [{ paths: ["M_A"] }],
        },
        2: {
          id: 2,
          title: "B",
          module_name: "M_B",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-b",
          findings: [{ paths: ["M_B_1"] }],
        },
        3: {
          id: 2,
          title: "B",
          module_name: "M_B",
          severity: "critical",
          url: "https://github.com/advisories/GHSA-a-a-b",
          findings: [{ paths: ["M_B_2"] }],
        },
      },
    } satisfies Parameters<typeof model.load>[0];

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical", "low"],
        advisoriesFound: ["GHSA-a-a-a", "GHSA-a-a-b"],
        advisoryPathsFound: ["GHSA-a-a-a|M_A", "GHSA-a-a-b|M_B_1", "GHSA-a-a-b|M_B_2"],
      }),
    );
  });

  it("should handle advisories that reference each other in a loop for npm 7", () => {
    const model = new Model({
      levels: { low: true, moderate: true, high: false, critical: false },
      allowlist: new Allowlist(),
    });

    const parsedAuditOutput = {
      vulnerabilities: {
        "GHSA-a-a-a": {
          isDirect: false,
          name: "GHSA-a-a-a",
          severity: "moderate",
          via: ["GHSA-a-a-b", "GHSA-a-a-c"],
          effects: ["GHSA-a-a-b"],
          range: ">=3.0.1",
          nodes: ["node_modules/package1"],
          fixAvailable: {
            name: "GHSA-a-a-b",
            version: "3.0.1",
            isSemVerMajor: true,
          },
        },
        "GHSA-a-a-b": {
          isDirect: false,
          name: "GHSA-a-a-b",
          severity: "moderate",
          via: ["GHSA-a-a-a"],
          effects: ["GHSA-a-a-a"],
          range: ">=3.0.2",
          nodes: ["node_modules/GHSA-a-a-b"],
          fixAvailable: {
            name: "GHSA-a-a-b",
            version: "3.0.1",
            isSemVerMajor: true,
          },
        },
        "GHSA-a-a-c": {
          name: "GHSA-a-a-c",
          isDirect: false,
          via: [
            {
              source: 123,
              name: "GHSA-a-a-c",
              dependency: "GHSA-a-a-c",
              title: "title",
              url: "https://github.com/advisories/GHSA-a-a-c",
              severity: "moderate" as const,
              range: ">2.1.1 <5.0.1",
            },
          ],
          effects: ["GHSA-a-a-c"],
        },
      },
    } satisfies Parameters<typeof model.load>[0];

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-a-a-c"],
        advisoryPathsFound: ["GHSA-a-a-c|GHSA-a-a-b>GHSA-a-a-a>GHSA-a-a-c"],
      }),
    );
  });

  it("should handle undefined `via`", () => {
    const model = new Model({
      levels: { low: true, moderate: true, high: false, critical: false },
      allowlist: new Allowlist(),
    });

    const parsedAuditOutput = {
      vulnerabilities: {
        package1: {
          name: "GHSA-a-a-a",
          severity: "moderate" as const,
          isDirect: false,
          via: ["GHSA-a-a-b", "GHSA-a-a-c"],
          effects: ["GHSA-a-a-b"],
          range: ">=3.0.1",
          nodes: ["node_modules/package1"],
          fixAvailable: {
            name: "GHSA-a-a-b",
            version: "3.0.1",
            isSemVerMajor: true,
          } as NPMAuditReportV2.FixAvailable,
        },
        "GHSA-a-a-b": {
          name: "GHSA-a-a-b",
          severity: "moderate" as const,
          isDirect: true,
          via: [],
          effects: ["GHSA-a-a-a"],
          range: ">=3.0.2",
          nodes: ["node_modules/GHSA-a-a-b"],
          fixAvailable: {
            name: "GHSA-a-a-b",
            version: "3.0.1",
            isSemVerMajor: true,
          } as NPMAuditReportV2.FixAvailable,
        },
        "GHSA-a-a-c": {
          name: "GHSA-a-a-c",
          isDirect: false,
          severity: "moderate" as const,
          via: [
            {
              source: 123,
              name: "GHSA-a-a-c",
              dependency: "GHSA-a-a-c",
              title: "title",
              url: "https://github.com/advisories/GHSA-a-a-c",
              severity: "moderate" as const,
              range: ">2.1.1 <5.0.1",
            },
          ],
          effects: ["GHSA-a-a-c"],
          range: ">2.1.1 <5.0.1",
          nodes: ["node_modules/GHSA-a-a-a/node_modules/GHSA-a-a-c"],
          fixAvailable: false as const,
        },
      },
    };

    const summary = model.load(parsedAuditOutput);
    expect(summary).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["moderate"],
        advisoriesFound: ["GHSA-a-a-c"],
        advisoryPathsFound: ["GHSA-a-a-c|GHSA-a-a-b>package1>GHSA-a-a-c"],
      }),
    );
  });

  it.each([
    ["left", "right"],
    ["right", "left"],
  ])("is stable across effect order for diamond graphs (%s, %s)", (first, second) => {
    const model = new Model({
      levels: { low: false, moderate: false, high: false, critical: true },
      allowlist: new Allowlist(),
    });
    const report = {
      vulnerabilities: {
        vulnerable: {
          name: "vulnerable",
          isDirect: false,
          via: [
            {
              source: 1,
              name: "vulnerable",
              dependency: "vulnerable",
              title: "diamond",
              url: "https://github.com/advisories/GHSA-diamond-diamond-diamond",
              severity: "critical",
              range: "*",
            },
          ],
          effects: ["middle"],
        },
        middle: {
          name: "middle",
          isDirect: false,
          via: ["vulnerable"],
          effects: [first, second],
        },
        left: {
          name: "left",
          isDirect: false,
          via: ["middle"],
          effects: ["right"],
        },
        right: {
          name: "right",
          isDirect: true,
          via: ["left", "middle"],
          effects: [],
        },
      },
    } satisfies Parameters<Model["load"]>[0];

    expect(model.load(report)).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-diamond-diamond-diamond"],
        advisoryPathsFound: [
          "GHSA-diamond-diamond-diamond|right>left>middle>vulnerable",
          "GHSA-diamond-diamond-diamond|right>middle>vulnerable",
        ],
      }),
    );
  });

  it("derives graph edges from `via` strings when `effects` is incomplete", () => {
    const model = new Model({
      levels: { low: false, moderate: false, high: false, critical: true },
      allowlist: new Allowlist(),
    });
    const report = {
      vulnerabilities: {
        vulnerable: {
          name: "vulnerable",
          isDirect: false,
          via: [
            {
              source: 1,
              name: "vulnerable",
              dependency: "vulnerable",
              title: "via",
              url: "https://github.com/advisories/GHSA-via-via-via",
              severity: "critical",
              range: "*",
            },
          ],
          effects: [],
        },
        middle: {
          name: "middle",
          isDirect: false,
          via: ["vulnerable"],
          effects: ["root"],
        },
        root: {
          name: "root",
          isDirect: true,
          via: ["middle"],
          effects: [],
        },
      },
    } satisfies Parameters<Model["load"]>[0];

    expect(model.load(report)).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-via-via-via"],
        advisoryPathsFound: ["GHSA-via-via-via|root>middle>vulnerable"],
      }),
    );
  });

  it("reports direct paths for intermediate direct dependencies", () => {
    const model = new Model({
      levels: { low: false, moderate: false, high: true, critical: false },
      allowlist: new Allowlist(),
    });
    const report = {
      vulnerabilities: {
        "nth-check": {
          name: "nth-check",
          isDirect: false,
          via: [
            {
              source: 1,
              name: "nth-check",
              dependency: "nth-check",
              title: "nth-check",
              url: "https://github.com/advisories/GHSA-rp65-9cf3-cjxr",
              severity: "high",
              range: "*",
            },
          ],
          effects: ["css-select"],
        },
        "css-select": {
          name: "css-select",
          isDirect: true,
          via: ["nth-check"],
          effects: ["renderkid"],
        },
        renderkid: {
          name: "renderkid",
          isDirect: true,
          via: ["css-select"],
          effects: [],
        },
      },
    } satisfies Parameters<Model["load"]>[0];

    expect(model.load(report)).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["high"],
        advisoriesFound: ["GHSA-rp65-9cf3-cjxr"],
        advisoryPathsFound: [
          "GHSA-rp65-9cf3-cjxr|css-select>nth-check",
          "GHSA-rp65-9cf3-cjxr|renderkid>css-select>nth-check",
        ],
      }),
    );
  });

  it("ignores links to modules that are missing from the report", () => {
    const model = new Model({
      levels: { low: false, moderate: false, high: false, critical: true },
      allowlist: new Allowlist(),
    });

    expect(
      model.load({
        vulnerabilities: {
          vulnerable: {
            name: "vulnerable",
            isDirect: false,
            via: [
              {
                source: 1,
                name: "vulnerable",
                dependency: "vulnerable",
                title: "dangling",
                url: "https://github.com/advisories/GHSA-dangle-dangle-dangle",
                severity: "critical",
                range: "*",
              },
              "ghost",
            ],
            effects: ["ghost"],
          },
        },
      } satisfies Parameters<Model["load"]>[0]),
    ).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-dangle-dangle-dangle"],
        advisoryPathsFound: ["GHSA-dangle-dangle-dangle|vulnerable"],
      }),
    );
  });

  it("does not report paths cut short by a cycle when a real top exists", () => {
    const report = {
      vulnerabilities: {
        vulnerable: {
          name: "vulnerable",
          isDirect: false,
          via: [
            {
              source: 1,
              name: "vulnerable",
              dependency: "vulnerable",
              title: "cycle",
              url: "https://github.com/advisories/GHSA-cycle-cycle-cycle",
              severity: "critical",
              range: "*",
            },
          ],
          effects: ["a"],
        },
        a: { name: "a", isDirect: false, via: ["vulnerable", "b"], effects: ["b"] },
        b: { name: "b", isDirect: false, via: ["a"], effects: ["a"] },
        root: { name: "root", isDirect: true, via: ["a"], effects: [] },
      },
    } satisfies Parameters<Model["load"]>[0];
    const levels = { low: false, moderate: false, high: false, critical: true };

    expect(new Model({ levels, allowlist: new Allowlist() }).load(report)).to.eql(
      summaryWithDefault({
        failedLevelsFound: ["critical"],
        advisoriesFound: ["GHSA-cycle-cycle-cycle"],
        advisoryPathsFound: ["GHSA-cycle-cycle-cycle|root>a>vulnerable"],
      }),
    );
    // With only the real path left, allowlisting it clears the advisory.
    expect(
      new Model({
        levels,
        allowlist: new Allowlist(["GHSA-cycle-cycle-cycle|root>a>vulnerable"]),
      }).load(report),
    ).to.eql(
      summaryWithDefault({
        allowlistedPathsFound: ["GHSA-cycle-cycle-cycle|root>a>vulnerable"],
      }),
    );
  });

  it("keeps an advisory with more paths than a call can take as arguments", () => {
    // Two packages per layer, each depending on both packages in the next
    // layer, gives 2^17 = 131072 paths to `vulnerable`.
    const layers = 17;
    const vulnerabilities: Record<string, NPMAuditReportV2.Advisory> = {
      vulnerable: {
        name: "vulnerable",
        severity: "critical",
        isDirect: false,
        via: [
          {
            source: 1,
            name: "vulnerable",
            dependency: "vulnerable",
            title: "wide",
            url: "https://github.com/advisories/GHSA-wide-wide-wide",
            severity: "critical",
            range: "*",
          },
        ],
        effects: layerNames(0),
        range: "*",
        nodes: [],
        fixAvailable: false,
      },
    };
    for (let layer = 0; layer < layers; layer++) {
      for (const side of [0, 1]) {
        vulnerabilities[layerName(layer, side)] = {
          name: layerName(layer, side),
          severity: "critical",
          isDirect: layer === layers - 1,
          via: layer === 0 ? ["vulnerable"] : layerNames(layer - 1),
          effects: layer === layers - 1 ? [] : layerNames(layer + 1),
          range: "*",
          nodes: [],
          fixAvailable: false,
        };
      }
    }
    const model = new Model({
      levels: { low: false, moderate: false, high: false, critical: true },
      allowlist: new Allowlist(),
    });

    const summary = model.load({ vulnerabilities });

    expect(summary.advisoryPathsFound).to.have.length(2 ** layers);
    expect(summary.advisoryPathsFound[0]).to.equal(
      `GHSA-wide-wide-wide|${Array.from({ length: layers }, (_, layer) => layerName(layer, 0))
        .toReversed()
        .join(">")}>vulnerable`,
    );
  });

  it.each<{ name: string; allowlist: string[]; expected: Partial<Summary> }>([
    {
      name: "module",
      allowlist: ["vulnerable-module"],
      expected: { allowlistedModulesFound: ["vulnerable-module"] },
    },
    {
      name: "advisory",
      allowlist: ["GHSA-low-low-low"],
      expected: { allowlistedAdvisoriesFound: ["GHSA-low-low-low"] },
    },
    {
      name: "path",
      allowlist: ["GHSA-low-low-low|app>vulnerable-module"],
      expected: { allowlistedPathsFound: ["GHSA-low-low-low|app>vulnerable-module"] },
    },
  ])(
    "records a below-threshold allowlisted $name as found rather than stale",
    ({ allowlist, expected }) => {
      const summary = new Model({
        levels: { low: false, moderate: true, high: true, critical: true },
        allowlist: new Allowlist(allowlist),
      }).load({
        advisories: {
          "GHSA-low-low-low": {
            id: 1,
            github_advisory_id: "GHSA-low-low-low",
            module_name: "vulnerable-module",
            severity: "low",
            url: "https://github.com/advisories/GHSA-low-low-low",
            findings: [{ paths: ["app>vulnerable-module"] }],
          },
        },
      });

      expect(summary).toEqual(
        summaryWithDefault({
          ...expected,
          allowlistedModulesNotFound: [],
          allowlistedAdvisoriesNotFound: [],
          allowlistedPathsNotFound: [],
        }),
      );
    },
  );

  it("classifies findings into allowed, below-threshold, unallowed, and stale entries", () => {
    const model = new Model({
      levels: { low: false, moderate: false, high: true, critical: true },
      allowlist: new Allowlist([
        "GHSA-allow-allow-allow",
        "GHSA-pathp-pathp-pathp|app>allowed-path",
        "stale-module",
        "GHSA-stale-stale-stale",
        "GHSA-old-old-old|app>old",
      ]),
    });
    model.load({
      advisories: {
        1: {
          id: 1,
          github_advisory_id: "GHSA-allow-allow-allow",
          module_name: "allowed-pkg",
          title: "Allowed advisory",
          severity: "high",
          url: "https://github.com/advisories/GHSA-allow-allow-allow",
          findings: [{ paths: ["app>allowed-pkg"] }],
        },
        2: {
          id: 2,
          github_advisory_id: "GHSA-pathp-pathp-pathp",
          module_name: "path-pkg",
          severity: "high",
          url: "https://github.com/advisories/GHSA-pathp-pathp-pathp",
          findings: [{ paths: ["app>allowed-path"] }],
        },
        3: {
          id: 3,
          github_advisory_id: "GHSA-bad-bad-bad",
          module_name: "bad-pkg",
          title: "Bad advisory",
          severity: "high",
          url: "https://github.com/advisories/GHSA-bad-bad-bad",
          findings: [{ paths: ["app>bad-b"] }, { paths: ["app>bad-a"] }],
        },
        4: {
          id: 4,
          github_advisory_id: "GHSA-low-low-low",
          module_name: "low-pkg",
          severity: "low",
          url: "https://github.com/advisories/GHSA-low-low-low",
          findings: [{ paths: ["app>low-pkg"] }],
        },
      },
    });

    expect(model.getClassifiedReport()).toEqual({
      allowed: [
        {
          id: "GHSA-allow-allow-allow",
          url: "https://github.com/advisories/GHSA-allow-allow-allow",
          severity: "high",
          module: "allowed-pkg",
          title: "Allowed advisory",
          paths: ["app>allowed-pkg"],
        },
        {
          id: "GHSA-pathp-pathp-pathp",
          url: "https://github.com/advisories/GHSA-pathp-pathp-pathp",
          severity: "high",
          module: "path-pkg",
          paths: ["app>allowed-path"],
        },
      ],
      belowThreshold: [
        {
          id: "GHSA-low-low-low",
          url: "https://github.com/advisories/GHSA-low-low-low",
          severity: "low",
          module: "low-pkg",
          paths: ["app>low-pkg"],
        },
      ],
      stale: {
        modules: ["stale-module"],
        advisories: ["GHSA-stale-stale-stale"],
        paths: ["GHSA-old-old-old|app>old"],
      },
      unallowed: [
        {
          id: "GHSA-bad-bad-bad",
          url: "https://github.com/advisories/GHSA-bad-bad-bad",
          severity: "high",
          module: "bad-pkg",
          title: "Bad advisory",
          paths: ["app>bad-a", "app>bad-b"],
        },
      ],
      summary: { status: "vulnerabilities-found", count: 1 },
    });
  });

  it("classifies module-allowlisted findings as allowed and info findings as below threshold", () => {
    const model = new Model({
      levels: { low: false, moderate: false, high: true, critical: true },
      allowlist: new Allowlist(["allowed-module"]),
    });
    model.load({
      advisories: {
        1: {
          id: 1,
          github_advisory_id: "GHSA-modu-modu-modu",
          module_name: "allowed-module",
          severity: "high",
          url: "https://github.com/advisories/GHSA-modu-modu-modu",
          findings: [{ paths: ["allowed-module"] }],
        },
        2: {
          id: 2,
          github_advisory_id: "GHSA-info-info-info",
          module_name: "info-module",
          title: "Info advisory",
          severity: "info",
          url: "https://github.com/advisories/GHSA-info-info-info",
          findings: [{ paths: ["info-module"] }],
        },
      },
    });

    const report = model.getClassifiedReport();
    expect(report.allowed).toEqual([
      {
        id: "GHSA-modu-modu-modu",
        url: "https://github.com/advisories/GHSA-modu-modu-modu",
        severity: "high",
        module: "allowed-module",
        paths: ["allowed-module"],
      },
    ]);
    expect(report.belowThreshold).toEqual([
      {
        id: "GHSA-info-info-info",
        url: "https://github.com/advisories/GHSA-info-info-info",
        severity: "info",
        module: "info-module",
        title: "Info advisory",
        paths: ["info-module"],
      },
    ]);
    expect(report.unallowed).toEqual([]);
    expect(report.summary).toEqual({ status: "suppressed-vulnerabilities", count: 1 });
  });

  it("derives classified summary statuses for stale and empty results", () => {
    const levels = { low: false, moderate: false, high: true, critical: true };
    const staleReport = new Model({
      levels,
      allowlist: new Allowlist(["missing-module", "GHSA-missing-miss-miss"]),
    }).getClassifiedReport();
    expect(staleReport.summary).toEqual({ status: "stale-overrides", count: 2 });

    const emptyReport = new Model({ levels, allowlist: new Allowlist() }).getClassifiedReport();
    expect(emptyReport).toEqual({
      allowed: [],
      belowThreshold: [],
      stale: { modules: [], advisories: [], paths: [] },
      unallowed: [],
      summary: { status: "none", count: 0 },
    });
  });

  it("merges duplicate classified advisories and keeps the first title", () => {
    const model = new Model({
      levels: { low: false, moderate: false, high: true, critical: true },
      allowlist: new Allowlist(),
    });
    const base = {
      id: 1,
      github_advisory_id: "GHSA-dupe-dupe-dupe",
      module_name: "dupe",
      severity: "high",
      url: "https://github.com/advisories/GHSA-dupe-dupe-dupe",
    } as const;
    model.process({ ...base, findings: [{ paths: ["b"] }] });
    model.process({ ...base, title: "First title", findings: [{ paths: ["a", "b"] }] });
    model.process({ ...base, title: "Second title", findings: [{ paths: ["c"] }] });

    expect(model.getClassifiedReport().unallowed).toEqual([
      {
        id: "GHSA-dupe-dupe-dupe",
        url: "https://github.com/advisories/GHSA-dupe-dupe-dupe",
        severity: "high",
        module: "dupe",
        title: "First title",
        paths: ["a", "b", "c"],
      },
    ]);
  });
});
