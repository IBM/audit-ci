import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli, runCliCommand } from "../lib/config.js";

const cli = path.resolve("dist/bin.js");
const packageVersion = (
  JSON.parse(readFileSync(path.resolve("package.json"), "utf8")) as { version: string }
).version;

function runCliProcess(...args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
}

function useArguments(...args: string[]) {
  process.argv = [process.execPath, "audit-ci", ...args];
}

describe("CLI process", () => {
  it("prints help", () => {
    const result = runCliProcess("--help");
    expect(result.status).toBe(0);
    expect(result.stdout).toMatch(/--config/);
    expect(result.stdout).toMatch(/--version/);
  });

  it("prints the version", () => {
    const result = runCliProcess("--version");
    expect(result.status).toBe(0);
    expect(result.stdout.trim()).toBe(packageVersion);
  });

  it("fails with the migration hint for removed options", () => {
    const result = runCliProcess("--moderate");
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/--moderate was removed in v8/);
    expect(result.stderr).toContain('"moderate": true');
    expect(result.stderr).toContain("#to-v8");
  });

  it("fails without a config file", () => {
    const result = runCliProcess();
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/requires a config file/);
  });
});

describe("runCli", () => {
  const originalArgv = process.argv;
  const directories: string[] = [];

  afterEach(() => {
    process.argv = originalArgv;
    vi.restoreAllMocks();
    for (const directory of directories.splice(0)) {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  function writeConfig(contents: string) {
    const directory = mkdtempSync(path.join(tmpdir(), "audit-ci-cli-"));
    directories.push(directory);
    const configPath = path.join(directory, "audit-ci.json");
    writeFileSync(configPath, contents);
    return configPath;
  }

  it("prints help and skips the audit", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    useArguments("--help");
    await expect(runCli()).resolves.toBeUndefined();
    expect(log).toHaveBeenCalledWith(expect.stringContaining("--config"));
  });

  it("prints the version and skips the audit", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    useArguments("--version");
    await expect(runCli()).resolves.toBeUndefined();
    expect(log).toHaveBeenCalledWith(packageVersion);
  });

  it("requires a config file", async () => {
    useArguments();
    await expect(runCli()).rejects.toThrow(/requires a config file/);
  });

  it.each([
    ["--moderate", '"moderate": true'],
    ["-m", '"moderate": true'],
    ["-a", '"allowlist": ["example"]'],
    ["--extra-args", '"extra-args": ["--offline"]'],
  ])("explains removed option %s with its config file replacement", async (flag, replacement) => {
    useArguments(flag);
    await expect(runCli()).rejects.toThrow(replacement);
  });

  it("rejects unknown options", async () => {
    useArguments("--unknown");
    await expect(runCli()).rejects.toThrow(/Unknown option '--unknown'/);
  });

  it("rejects positional arguments", async () => {
    useArguments("audit-ci.jsonc");
    await expect(runCli()).rejects.toThrow(/Unexpected argument/);
  });

  it("rejects extra positionals after sync", async () => {
    useArguments("sync", "extra");
    await expect(runCli()).rejects.toThrow(/Unexpected argument/);
  });

  it("loads the sync command with its raw config and text", async () => {
    const configPath = writeConfig(
      '{\n  // comment\n  "package-manager": "npm",\n  "moderate": true,\n  "allowlist": ["GHSA-keep-keep-keep"]\n}\n',
    );
    useArguments("sync", "--config", configPath);

    const action = await runCliCommand();

    expect(action).toEqual(
      expect.objectContaining({
        command: "sync",
        configPath,
        rawText: readFileSync(configPath, "utf8"),
        rawConfig: expect.objectContaining({
          moderate: true,
          allowlist: ["GHSA-keep-keep-keep"],
        }),
      }),
    );
    if (action?.command !== "sync") {
      throw new Error("expected a sync action");
    }
    expect(action.config.levels.moderate).toBe(true);
  });

  it("does not mutate raw config extra-args when mapping the CLI config", async () => {
    const configPath = writeConfig('{"package-manager": "npm", "extra-args": ["\\\\--offline"]}');
    useArguments("sync", "--config", configPath);

    const action = await runCliCommand();

    if (action?.command !== "sync") {
      throw new Error("expected a sync action");
    }
    expect(action.config["extra-args"]).toEqual(["--offline"]);
    expect(action.rawConfig["extra-args"]).toEqual(["\\--offline"]);
  });

  it("reports unreadable config files with their path", async () => {
    useArguments("--config", "this-file-does-not-exist.json");
    await expect(runCli()).rejects.toThrow(
      /Cannot read config file this-file-does-not-exist\.json/,
    );
  });

  it.each(["[]", "null", "42"])("rejects the non-object config file %s", async (contents) => {
    useArguments("--config", writeConfig(contents));
    await expect(runCli()).rejects.toThrow(/expected a JSON object/);
  });

  it("rejects unknown config keys", async () => {
    useArguments("--config", writeConfig('{"_npm": "echo compromised"}'));
    await expect(runCli()).rejects.toThrow(/Unknown config key '_npm'/);
  });

  it.each(["report", "summary"])("rejects the dead config key %s", async (key) => {
    useArguments("--config", writeConfig(`{"${key}": true}`));
    await expect(runCli()).rejects.toThrow(new RegExp(`Unknown config key '${key}'`));
  });

  it.each([
    ['{"allowlist": "GHSA-rvg8-pwq2-xj7q"}', "allowlist", "array", "string"],
    ['{"extra-args": "--offline"}', "extra-args", "array", "string"],
    ['{"moderate": "false"}', "moderate", "boolean", "string"],
    ['{"retry-count": "5"}', "retry-count", "number", "string"],
    ['{"skip-dev": null}', "skip-dev", "boolean", "null"],
  ])("rejects the wrongly typed value in %s", async (contents, key, expected, actual) => {
    useArguments("--config", writeConfig(contents));
    await expect(runCli()).rejects.toThrow(
      new RegExp(`Invalid config value for '${key}'.*expected ${expected}, got ${actual}`),
    );
  });

  it.each([
    ["[null]", /entry 0 must be a string or a non-empty object, got null/],
    ["[42]", /entry 0 must be a string or a non-empty object, got number/],
    ["[{}]", /entry 0 must be a string or a non-empty object, got object/],
    ['[{"axios": true}]', /entry 'axios'.*expected an object, got boolean/],
    [
      '[{"axios": {"active": "false"}}]',
      /entry 'axios' key 'active'.*expected boolean, got string/,
    ],
    ['[{"axios": {"notes": 42}}]', /entry 'axios' key 'notes'.*expected string, got number/],
    [
      '[{"axios": {"expiry": true}}]',
      /entry 'axios' key 'expiry'.*expected string or finite number, got boolean/,
    ],
    [
      '[{"axios": {"expiry": NaN}}]',
      /entry 'axios' key 'expiry'.*expected string or finite number, got NaN/,
    ],
    [
      '[{"axios": {"expiry": Infinity}}]',
      /entry 'axios' key 'expiry'.*expected string or finite number, got Infinity/,
    ],
  ])("rejects malformed allowlist value %s", async (allowlist, message) => {
    useArguments("--config", writeConfig(`{"allowlist": ${allowlist}}`));
    await expect(runCli()).rejects.toThrow(message);
  });

  it("ignores extra metadata fields inside allowlist content", async () => {
    useArguments(
      "--config",
      writeConfig(
        '{"allowlist": [{"axios": {"active": true, "notes": "reviewed", "ticket": "SEC-123"}}]}',
      ),
    );
    const config = await runCli();
    expect(config?.allowlist.modules).toEqual(["axios"]);
  });

  it("rejects non-string extra-arg values", async () => {
    useArguments("--config", writeConfig('{"extra-args": ["--offline", 42]}'));
    await expect(runCli()).rejects.toThrow(
      /Invalid config value for 'extra-args'.*expected an array of strings, got number at index 1/,
    );
  });

  it("rejects invalid output formats", async () => {
    useArguments("--config", writeConfig('{"output-format": "yaml"}'));
    await expect(runCli()).rejects.toThrow(/Invalid output format: yaml/);
  });

  it("rejects invalid report types", async () => {
    useArguments("--config", writeConfig('{"report-type": "bogus"}'));
    await expect(runCli()).rejects.toThrow(/Invalid report type/);
  });

  it("rejects invalid package managers", async () => {
    useArguments("--config", writeConfig('{"package-manager": "bogus"}'));
    await expect(runCli()).rejects.toThrow(/Unexpected package manager argument/);
  });

  it("parses a minimal config file", async () => {
    useArguments(
      "--config",
      writeConfig(
        '{"package-manager": "npm", "moderate": true, "registry": "https://registry.example.com"}',
      ),
    );
    const config = await runCli();
    expect(config?.levels.moderate).toBe(true);
    expect(config?.["extra-args"]).toEqual([]);
    expect(config?.registry).toBe("https://registry.example.com");
  });
});
