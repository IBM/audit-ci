/* eslint-disable @typescript-eslint/no-require-imports */
// Release tooling runs on Node 24; published runtime support stays unchanged.
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "audit-ci-package-"));
const npm = process.env.npm_execpath;
assert(npm, "Run this check through npm run test:package");

function run(command, arguments_, cwd) {
  const result = spawnSync(command, arguments_, {
    cwd,
    encoding: "utf8",
    env: { ...process.env, npm_config_cache: path.join(temporary, "cache") },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout;
}

try {
  const packed = JSON.parse(
    run(
      process.execPath,
      [
        npm,
        "pack",
        "--json",
        "--ignore-scripts",
        "--pack-destination",
        temporary,
      ],
      root,
    ),
  )[0];
  const installed = path.join(temporary, "installed");
  fs.mkdirSync(installed);
  fs.writeFileSync(path.join(installed, "package.json"), '{"private":true}');
  run(
    process.execPath,
    [
      npm,
      "install",
      path.join(temporary, packed.filename),
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
    ],
    installed,
  );
  const packageRoot = path.join(installed, "node_modules/audit-ci");
  const manifest = JSON.parse(
    fs.readFileSync(path.join(packageRoot, "package.json"), "utf8"),
  );
  const binary =
    typeof manifest.bin === "string" ? manifest.bin : manifest.bin["audit-ci"];
  const cli = path.join(packageRoot, binary);
  assert.match(
    run(process.execPath, [cli, "--help"], installed),
    /package-manager/,
  );
  for (const key of ["_npm", "_pnpm", "_yarn"]) {
    const config = path.join(temporary, "config.json");
    fs.writeFileSync(config, JSON.stringify({ [key]: process.execPath }));
    const result = spawnSync(
      process.execPath,
      [cli, "--config", config, "-p", "yarn"],
      { cwd: installed, encoding: "utf8" },
    );
    assert.ifError(result.error);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Unknown argument/);
  }
  if (manifest.exports) {
    const esm = run(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        "import { runAuditCi } from 'audit-ci'; if (typeof runAuditCi !== 'function') process.exit(1);",
      ],
      installed,
    );
    assert.equal(esm, "");
    run(
      process.execPath,
      [
        "-e",
        "if (typeof require('audit-ci').runAuditCi !== 'function') process.exit(1);",
      ],
      installed,
    );
  }
  console.log(
    `Verified packed audit-ci@${manifest.version}: installation, CLI and executable override rejection.`,
  );
} finally {
  fs.rmSync(temporary, { recursive: true, force: true });
}
