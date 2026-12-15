import { spawnSync } from "child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runCli } from "../lib/config.js";

describe("configuration executable boundary", () => {
  let directory: string;
  const originalArgv = process.argv;

  beforeEach(() => {
    directory = mkdtempSync(path.join(tmpdir(), "audit-ci-config-"));
  });

  afterEach(() => {
    process.argv = originalArgv;
    rmSync(directory, { recursive: true, force: true });
  });

  for (const key of ["_npm", "_pnpm", "_yarn", "_bun", "_futureExecutable"]) {
    for (const source of ["file", "cli", "nested"] as const) {
      it(`rejects ${key} from ${source} before running an auditor`, () => {
        const marker = path.join(directory, "executed");
        const payload = `echo compromised > "${marker}"; echo 1.22.19`;
        const configPath = path.join(directory, "audit-ci.json");
        writeFileSync(
          configPath,
          JSON.stringify(
            source === "file"
              ? { [key]: payload, "package-manager": "yarn" }
              : source === "nested"
                ? { [key]: { executable: payload }, "package-manager": "yarn" }
                : {},
          ),
        );
        const cliArguments = [path.resolve("dist/bin.js"), "--config", configPath];
        if (source === "cli") {
          cliArguments.push(`--${key}`, payload);
        }
        const result = spawnSync(process.execPath, cliArguments, {
          encoding: "utf8",
        });
        expect(result.error).toBeUndefined();
        expect(result.status).toBe(1);
        expect(result.stderr).toMatch(/Unknown (option|config key)/);
        expect(result.stderr).toContain(key);
        expect(() => readFileSync(marker, "utf8")).toThrow();
        expect(result.stdout).not.toContain("Passed");
      });
    }
  }

  for (const extension of ["json", "jsonc", "json5"]) {
    it(`preserves documented ${extension} configuration and schema metadata`, async () => {
      const configPath = path.join(directory, `audit-ci.${extension}`);
      const config = {
        $schema: "https://example.com/schema.json",
        high: true,
        "package-manager": "npm",
        allowlist: [{ "GHSA-test-test-test": { notes: "reviewed" } }],
        "extra-args": ["\\--offline"],
      };
      writeFileSync(
        configPath,
        extension === "json"
          ? JSON.stringify(config)
          : `// configuration comment\n${JSON.stringify(config)}`,
      );
      process.argv = [process.execPath, "audit-ci", "--config", configPath];
      const parsed = (await runCli())!;
      expect(parsed["package-manager"]).toBe("npm");
      expect(parsed.levels).toEqual({
        low: false,
        moderate: false,
        high: true,
        critical: true,
      });
      expect(parsed["extra-args"]).toEqual(["--offline"]);
      expect(parsed.allowlist).toBeDefined();
      // Internal executable overrides and metadata must never carry a value from the config file.
      for (const key of ["_npm", "_pnpm", "_yarn", "_bun", "$schema", "_"]) {
        expect((parsed as Record<string, unknown>)[key]).toBeUndefined();
      }
    });
  }
});
