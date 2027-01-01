import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import jju from "jju";
import { afterEach, describe, expect, it, vi } from "vitest";
import audit from "../lib/audit.js";
import {
  applySyncResult,
  computeSync,
  computeSyncFromSummary,
  printSyncResult,
  syncConfigFile,
  type SyncResult,
} from "../lib/sync.js";
import { config, summaryWithDefault } from "./common.js";

vi.mock("../lib/audit.js", () => ({ default: vi.fn() }));

const directories: string[] = [];
function tempDir() {
  const directory = mkdtempSync(path.join(tmpdir(), "audit-ci-sync-"));
  directories.push(directory);
  return directory;
}

afterEach(() => {
  vi.resetAllMocks();
  for (const directory of directories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

describe("applySyncResult", () => {
  it("adds missing entries and removes stale entries while preserving JSONC formatting", () => {
    const rawText = `{
  // keep this comment
  "moderate": true,
  "allowlist": [
    "GHSA-old-old-old",
    { "GHSA-path-path-path|old>path": { "active": true } },
    { "stale-module": { "active": true }, "kept-module": { "active": true, "notes": "keep" } },
    { "inactive-module": { "active": false, "notes": "disabled by choice" } },
    { "GHSA-keep-keep-keep": { "active": true, "notes": "keep" } },
  ],
  "output-format": "text",
}
`;
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const result: SyncResult = {
      added: [
        {
          id: "GHSA-new-new-new",
          url: "https://github.com/advisories/GHSA-new-new-new",
          paths: ["app>new"],
        },
      ],
      removed: {
        modules: ["stale-module"],
        advisories: ["GHSA-old-old-old"],
        paths: ["GHSA-path-path-path|old>path"],
      },
      skipped: [],
    };

    const { changed, updatedText } = applySyncResult(rawText, rawConfig, result);
    const updated = jju.parse(updatedText) as { allowlist: unknown[] };

    expect(changed).toBe(true);
    expect(updatedText).toContain("// keep this comment");
    expect(updated.allowlist).toEqual([
      { "kept-module": { active: true, notes: "keep" } },
      { "inactive-module": { active: false, notes: "disabled by choice" } },
      { "GHSA-keep-keep-keep": { active: true, notes: "keep" } },
      "GHSA-new-new-new",
    ]);
  });

  it("does not leave a whitespace-only line when removing the first key of an entry", () => {
    const rawText = `{
  "allowlist": [
    {
      "GHSA-old-old-old": {
        "active": true,
      },
      "GHSA-keep-keep-keep": {
        "active": false,
        "notes": "keep",
      },
    },
  ],
}
`;
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const result: SyncResult = {
      added: [],
      removed: { modules: [], advisories: ["GHSA-old-old-old"], paths: [] },
      skipped: [],
    };

    const { updatedText } = applySyncResult(rawText, rawConfig, result);

    expect(updatedText).not.toMatch(/^[ \t]+$/m);
    expect(updatedText).toContain('    {\n      "GHSA-keep-keep-keep"');
  });

  it("preserves an original whitespace-only line while removing the introduced one", () => {
    const indentation = " ".repeat(6);
    const rawText = `{
  "allowlist": [
    {
      "GHSA-old-old-old": {
        "active": true,
      },
      "GHSA-keep-keep-keep": {
        "active": false,
        "notes": "keep",
      },
    },
    {
      "GHSA-other-other": {
${indentation}
        "active": true,
      },
    },
  ],
}
`;
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const result: SyncResult = {
      added: [],
      removed: { modules: [], advisories: ["GHSA-old-old-old"], paths: [] },
      skipped: [],
    };

    const { updatedText } = applySyncResult(rawText, rawConfig, result);

    expect(updatedText).toBe(`{
  "allowlist": [
    {
      "GHSA-keep-keep-keep": {
        "active": false,
        "notes": "keep",
      },
    },
    {
      "GHSA-other-other": {
${indentation}
        "active": true,
      },
    },
  ],
}
`);
  });

  it("returns the original text when there is nothing to sync", () => {
    const rawText = '{"allowlist": ["GHSA-keep-keep-keep"]}\n';
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const result: SyncResult = {
      added: [],
      removed: { modules: [], advisories: [], paths: [] },
      skipped: [],
    };

    expect(applySyncResult(rawText, rawConfig, result)).toEqual({
      changed: false,
      result,
      updatedText: rawText,
    });
  });

  it("creates an allowlist when the config has none", () => {
    const rawText = '{"moderate": true}\n';
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const result: SyncResult = {
      added: [{ id: "GHSA-new-new-new", url: "https://example.com", paths: ["pkg"] }],
      removed: { modules: [], advisories: [], paths: [] },
      skipped: [],
    };

    const { changed, updatedText } = applySyncResult(rawText, rawConfig, result);

    expect(changed).toBe(true);
    expect(jju.parse(updatedText)).toEqual({ moderate: true, allowlist: ["GHSA-new-new-new"] });
  });

  it("adds non-GHSA advisories as path entries", () => {
    const url = "https://nvd.nist.gov/vuln/detail/CVE-2021-23337";
    const rawText = '{"allowlist": []}\n';
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const advisory = { id: url, url, paths: ["app>pkg", "other>pkg"] };
    const result: SyncResult = {
      added: [advisory],
      removed: { modules: [], advisories: [], paths: [] },
      skipped: [],
    };

    const outcome = applySyncResult(rawText, rawConfig, result);

    expect(outcome.changed).toBe(true);
    expect(jju.parse(outcome.updatedText)).toEqual({
      allowlist: [`${url}|app>pkg`, `${url}|other>pkg`],
    });
    expect(outcome.result.added).toEqual([advisory]);
  });

  it("fails when a non-GHSA advisory has no paths to allowlist", () => {
    const url = "https://nvd.nist.gov/vuln/detail/CVE-2021-23337";
    const result: SyncResult = {
      added: [{ id: url, url, paths: [] }],
      removed: { modules: [], advisories: [], paths: [] },
      skipped: [],
    };

    expect(() => applySyncResult('{"allowlist": []}\n', {}, result)).toThrow(
      /has no dependency paths to add to the allowlist/,
    );
  });

  it.each([
    ["inactive", '{"GHSA-new-new-new": {"active": false, "notes": "review gate"}}'],
    ["expired", '{"GHSA-new-new-new": {"expiry": "2000-01-01", "notes": "expired"}}'],
  ])("preserves an existing %s entry and skips adding a duplicate", (_name, rawEntry) => {
    const rawText = `{"allowlist": [${rawEntry}]}\n`;
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const advisory = {
      id: "GHSA-new-new-new",
      url: "https://example.com",
      paths: ["pkg"],
    };
    const result: SyncResult = {
      added: [advisory],
      removed: { modules: [], advisories: [], paths: [] },
      skipped: [],
    };

    const outcome = applySyncResult(rawText, rawConfig, result);

    expect(outcome.changed).toBe(false);
    expect(outcome.updatedText).toBe(rawText);
    expect(outcome.result.added).toEqual([]);
    expect(outcome.result.skipped).toEqual([advisory]);
  });
});

describe("computeSyncFromSummary", () => {
  it("builds the sync result from failing advisories and stale allowlist entries", () => {
    const rawText = '{"allowlist": ["GHSA-old-old-old"]}\n';
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const summary = summaryWithDefault({
      advisoriesFound: ["GHSA-new-new-new", "GHSA-info-info-info"],
      failingAdvisoriesFound: ["GHSA-new-new-new"],
      advisoryPathsFound: ["GHSA-new-new-new|app>new"],
      allowlistedAdvisoriesNotFound: ["GHSA-old-old-old"],
    });

    const outcome = computeSyncFromSummary(rawText, rawConfig, summary);

    expect(outcome.result).toEqual({
      added: [
        {
          id: "GHSA-new-new-new",
          url: "https://github.com/advisories/GHSA-new-new-new",
          paths: ["app>new"],
        },
      ],
      removed: { modules: [], advisories: ["GHSA-old-old-old"], paths: [] },
      skipped: [],
    });
    expect(outcome.changed).toBe(true);
    expect(jju.parse(outcome.updatedText)).toEqual({ allowlist: ["GHSA-new-new-new"] });
  });

  it("writes non-GHSA failing advisories as path entries", () => {
    const url = "https://nvd.nist.gov/vuln/detail/CVE-2021-23337";
    const rawText = '{"allowlist": []}\n';
    const rawConfig = jju.parse(rawText) as Record<string, unknown>;
    const summary = summaryWithDefault({
      advisoriesFound: [url],
      failingAdvisoriesFound: [url],
      advisoryPathsFound: [`${url}|app>pkg`],
    });

    const outcome = computeSyncFromSummary(rawText, rawConfig, summary);

    expect(outcome.changed).toBe(true);
    expect(outcome.result.added).toEqual([{ id: url, url, paths: ["app>pkg"] }]);
    expect(jju.parse(outcome.updatedText)).toEqual({
      allowlist: [`${url}|app>pkg`],
    });
  });
});

describe("computeSync", () => {
  it("runs a quiet audit with failing advisory ids enabled", async () => {
    const summary = summaryWithDefault({
      advisoriesFound: ["GHSA-new-new-new"],
      failingAdvisoriesFound: ["GHSA-new-new-new"],
      advisoryPathsFound: ["GHSA-new-new-new|app>new"],
    });
    vi.mocked(audit).mockResolvedValue(summary);
    const cliConfig = config({ "package-manager": "npm" });
    const rawText = '{"allowlist": []}\n';

    const outcome = await computeSync(
      rawText,
      jju.parse(rawText) as Record<string, unknown>,
      cliConfig,
    );

    expect(audit).toHaveBeenCalledWith(
      expect.objectContaining({ _quiet: true, _includeFailingAdvisories: true }),
      expect.any(Function),
    );
    expect(outcome.result.added[0]?.id).toBe("GHSA-new-new-new");
  });

  it("throws when the audit could not be performed", async () => {
    vi.mocked(audit).mockResolvedValue(undefined);
    const cliConfig = config({ "package-manager": "npm" });

    await expect(computeSync("{}", {}, cliConfig)).rejects.toThrow(
      "Cannot sync allowlist because the audit could not be performed.",
    );
  });
});

describe("syncConfigFile", () => {
  it("writes the updated config when it changed", async () => {
    const directory = tempDir();
    const configPath = path.join(directory, "audit-ci.jsonc");
    const rawText = '{"allowlist": ["GHSA-old-old-old"]}\n';
    writeFileSync(configPath, rawText);
    vi.mocked(audit).mockResolvedValue(
      summaryWithDefault({
        advisoriesFound: ["GHSA-new-new-new"],
        failingAdvisoriesFound: ["GHSA-new-new-new"],
        advisoryPathsFound: ["GHSA-new-new-new|app>new"],
        allowlistedAdvisoriesNotFound: ["GHSA-old-old-old"],
      }),
    );

    const result = await syncConfigFile({
      configPath,
      config: config({ "package-manager": "npm" }),
      rawConfig: jju.parse(rawText) as Record<string, unknown>,
      rawText,
    });

    expect(result.added[0]?.id).toBe("GHSA-new-new-new");
    expect(jju.parse(readFileSync(configPath, "utf8"))).toEqual({
      allowlist: ["GHSA-new-new-new"],
    });
  });

  it("does not rewrite the config when nothing changed", async () => {
    const directory = tempDir();
    const configPath = path.join(directory, "audit-ci.json");
    const rawText = '{"allowlist": []}\n';
    writeFileSync(configPath, rawText);
    vi.mocked(audit).mockResolvedValue(summaryWithDefault());

    await syncConfigFile({
      configPath,
      config: config({ "package-manager": "npm" }),
      rawConfig: jju.parse(rawText) as Record<string, unknown>,
      rawText,
    });

    expect(readFileSync(configPath, "utf8")).toBe(rawText);
  });
});

describe("printSyncResult", () => {
  it("prints JSON output", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const result: SyncResult = {
      added: [],
      removed: { modules: [], advisories: [], paths: [] },
      skipped: [],
    };
    try {
      printSyncResult(result, "json");
      expect(logSpy.mock.calls).toEqual([[JSON.stringify(result, undefined, 2)]]);
    } finally {
      logSpy.mockRestore();
    }
  });

  it("reports when the allowlist is already up to date", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      printSyncResult(
        { added: [], removed: { modules: [], advisories: [], paths: [] }, skipped: [] },
        "text",
      );
      expect(logSpy.mock.calls).toEqual([["Allowlist is already up to date."]]);
    } finally {
      logSpy.mockRestore();
    }
  });

  it("prints added, skipped, and removed entries in text output", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const result: SyncResult = {
      added: [
        { id: "GHSA-new-new-new", url: "https://example.com", paths: ["app>new"] },
        { id: "GHSA-two-two-two", url: "https://example.com", paths: [] },
      ],
      removed: {
        modules: ["old-module"],
        advisories: ["GHSA-old-old-old"],
        paths: ["GHSA-old-old-old|old"],
      },
      skipped: [
        { id: "GHSA-skip-skip-skip", url: "https://example.com", paths: ["app>skip"] },
        { id: "GHSA-skip-two-two", url: "https://example.com", paths: [] },
      ],
    };
    try {
      printSyncResult(result, "text");
      expect(logSpy.mock.calls).toEqual([
        [
          [
            "Added 2 allowlist entries:",
            "  GHSA-new-new-new",
            "    app>new",
            "  GHSA-two-two-two",
            "Skipped 2 failing advisories with inactive or expired allowlist entries:",
            "  GHSA-skip-skip-skip",
            "    app>skip",
            "  GHSA-skip-two-two",
            "Removed 3 stale allowlist entries:",
            "  modules: old-module",
            "  advisories: GHSA-old-old-old",
            "  paths: GHSA-old-old-old|old",
          ].join("\n"),
        ],
      ]);
    } finally {
      logSpy.mockRestore();
    }
  });

  it("uses singular wording for one added, skipped, and removed entry", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const result: SyncResult = {
      added: [{ id: "GHSA-new-new-new", url: "https://example.com", paths: ["app>new"] }],
      removed: { modules: ["old-module"], advisories: [], paths: [] },
      skipped: [{ id: "GHSA-skip-skip-skip", url: "https://example.com", paths: ["app>skip"] }],
    };
    try {
      printSyncResult(result, "text");
      const output = String(logSpy.mock.calls[0]?.[0]);
      expect(output).toContain("Added 1 allowlist entry:");
      expect(output).toContain(
        "Skipped 1 failing advisory with an inactive or expired allowlist entry:",
      );
      expect(output).toContain("Removed 1 stale allowlist entry:");
    } finally {
      logSpy.mockRestore();
    }
  });
});
