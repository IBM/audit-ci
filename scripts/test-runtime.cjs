/* eslint-disable @typescript-eslint/no-require-imports */
const assert = require("assert");
const { spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const tarball = process.argv[2];
assert(tarball, "Pass the built package tarball to test:runtime");
const npm = process.env.npm_execpath;
assert(npm, "Run through npm run test:runtime");
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "audit-ci-runtime-"));

function run(cliArguments) {
  const result = spawnSync(process.execPath, cliArguments, {
    cwd: temporary,
    encoding: "utf8",
    env: { ...process.env, npm_config_cache: path.join(temporary, "cache") },
  });
  assert.ifError(result.error);
  assert.strictEqual(result.status, 0, result.stderr || result.stdout);
  return result.stdout;
}

try {
  fs.writeFileSync(path.join(temporary, "package.json"), '{"private":true}');
  run([
    npm,
    "install",
    path.resolve(tarball),
    "--ignore-scripts",
    "--production",
    "--no-audit",
    "--no-fund",
  ]);
  const packageRoot = path.join(temporary, "node_modules/audit-ci");
  const manifest = JSON.parse(
    fs.readFileSync(path.join(packageRoot, "package.json"), "utf8"),
  );
  const binary =
    typeof manifest.bin === "string" ? manifest.bin : manifest.bin["audit-ci"];
  const cli = path.join(packageRoot, binary);
  assert(run([cli, "--help"]).includes("package-manager"));
  assert(run([cli, "--version"]).includes(manifest.version));
  assert.strictEqual(typeof require(packageRoot).runAuditCi, "function");
  if (manifest.exports) {
    run([
      "--input-type=module",
      "-e",
      "import {runAuditCi} from 'audit-ci'; if(typeof runAuditCi !== 'function') process.exit(1);",
    ]);
  }
  for (const key of ["_npm", "_pnpm", "_yarn"]) {
    const config = path.join(temporary, "audit-ci.json");
    fs.writeFileSync(config, JSON.stringify({ [key]: process.execPath }));
    const result = spawnSync(
      process.execPath,
      [cli, "--config", config, "-p", "npm"],
      { cwd: temporary, encoding: "utf8" },
    );
    assert.ifError(result.error);
    assert.strictEqual(result.status, 1);
    assert(/Unknown argument/.test(result.stderr), result.stderr);
  }
  console.log(
    `Verified audit-ci@${manifest.version} installation, CLI, library imports and config rejection on ${process.version}.`,
  );
} finally {
  if (fs.rmSync) fs.rmSync(temporary, { recursive: true, force: true });
  else fs.rmdirSync(temporary, { recursive: true });
}
