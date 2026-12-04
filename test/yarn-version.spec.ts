import {
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "fs";
import { tmpdir } from "os";
import path from "path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { getYarnVersion } from "../lib/yarn-version.js";

describe("Yarn version execution", () => {
  let directory: string;

  beforeEach(() => {
    directory = mkdtempSync(path.join(tmpdir(), "audit-ci-version-"));
  });

  afterEach(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  function executable(source: string) {
    const script = path.join(directory, "fake yarn.cjs");
    writeFileSync(script, `#!/usr/bin/env node\n${source}`, { mode: 0o755 });
    if (process.platform !== "win32") return script;
    const shim = path.join(directory, "fake yarn.cmd");
    writeFileSync(shim, `@"${process.execPath}" "${script}" %*\r\n`);
    return shim;
  }

  it("passes a spaced executable path, arguments and cwd without shell parsing", () => {
    const marker = path.join(directory, "arguments.json");
    const yarn = executable(
      `require('fs').writeFileSync(${JSON.stringify(marker)}, JSON.stringify({args: process.argv.slice(2), cwd: process.cwd()})); console.log('1.22.19');`,
    );
    expect(getYarnVersion(yarn, directory)).toBe("1.22.19");
    expect(JSON.parse(readFileSync(marker, "utf8"))).toEqual({
      args: ["-v"],
      cwd: realpathSync(directory),
    });
    rmSync(marker);
    expect(getYarnVersion(yarn, directory)).toBe("1.22.19");
    expect(existsSync(marker)).toBe(false);
  });

  it("does not execute shell syntax in an executable name", () => {
    const marker = path.join(directory, "executed");
    expect(() =>
      getYarnVersion(`echo compromised > "${marker}"; echo 1.22.19`, directory),
    ).toThrow();
    expect(existsSync(marker)).toBe(false);
  });

  it("rejects a failed version command and does not cache its output", () => {
    const yarn = executable("console.log('1.22.19'); process.exit(1);");
    expect(() => getYarnVersion(yarn, directory)).toThrow(
      "Yarn version lookup failed",
    );
    executable("console.log('1.22.22');");
    expect(getYarnVersion(yarn, directory)).toBe("1.22.22");
  });
});
