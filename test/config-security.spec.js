const assert = require("assert");
const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

describe("configuration executable boundary", function configSecurityTests() {
  this.timeout(10_000);
  const root = path.resolve(__dirname, "..");
  const typed = fs.existsSync(path.join(root, "lib/config.ts"));
  const cli = path.join(root, typed ? "dist/bin.js" : "lib/audit-ci.js");
  let directory;

  beforeEach(() => {
    directory = fs.mkdtempSync(path.join(os.tmpdir(), "audit-ci-config-"));
  });

  afterEach(() => {
    for (const file of fs.readdirSync(directory)) {
      fs.unlinkSync(path.join(directory, file));
    }
    fs.rmdirSync(directory);
  });

  for (const key of ["_npm", "_pnpm", "_yarn", "_futureExecutable"]) {
    for (const source of ["file", "cli", "nested"]) {
      it(`rejects ${key} from ${source} before running an auditor`, () => {
        const marker = path.join(directory, "executed");
        const payload = `echo compromised > "${marker}"; echo 1.22.19`;
        const configPath = path.join(directory, "audit-ci.json");
        const config = {};
        if (source === "file") config[key] = payload;
        if (source === "nested") config[key] = { executable: payload };
        fs.writeFileSync(configPath, JSON.stringify(config));
        const cliArguments = [cli, "--config", configPath, "-p", "yarn"];
        if (source === "cli") cliArguments.push(`--${key}`, payload);
        const result = childProcess.spawnSync(process.execPath, cliArguments, {
          encoding: "utf8",
          timeout: 5000,
        });
        assert.ifError(result.error);
        assert.strictEqual(result.status, 1);
        assert(/Unknown argument/.test(result.stderr), result.stderr);
        assert.strictEqual(fs.existsSync(marker), false);
        assert.strictEqual(result.stdout.includes("Passed"), false);
      });
    }
  }

  it("preserves documented options, aliases, CLI precedence and schema metadata", () => {
    const configPath = path.join(directory, "audit-ci.json");
    fs.writeFileSync(
      configPath,
      JSON.stringify({
        $schema: "https://example.com/schema.json",
        high: false,
        "package-manager": "npm",
      })
    );
    const argv = [process.execPath, cli, "--config", configPath, "--high"];
    const configModule = path.join(root, "dist/config.js");
    const auditModule = path.join(root, "lib/audit.js");
    const report =
      "console.log('CONFIG:' + JSON.stringify({ levels: config.levels, internal: config._yarn }));";
    const program = `process.argv = ${JSON.stringify(argv)}; ${
      typed
        ? `require(${JSON.stringify(
            configModule
          )}).runYargs().then(config => { ${report} });`
        : `require.cache[require.resolve(${JSON.stringify(
            auditModule
          )})] = { exports: (pm, config) => { ${report} return Promise.resolve(); } }; require(${JSON.stringify(
            cli
          )});`
    }`;
    const result = childProcess.spawnSync(process.execPath, ["-e", program], {
      encoding: "utf8",
    });
    assert.ifError(result.error);
    assert.strictEqual(result.status, 0, result.stderr);
    const line = result.stdout
      .split("\n")
      .find((value) => value.startsWith("CONFIG:"));
    assert(line, result.stdout);
    const parsed = JSON.parse(line.slice(7));
    assert.deepStrictEqual(parsed.levels, {
      low: false,
      moderate: false,
      high: true,
      critical: true,
    });
    assert.strictEqual(parsed.internal, undefined);
  });
});
