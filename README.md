# audit-ci

[![npm version](https://img.shields.io/npm/v/audit-ci.svg)](https://www.npmjs.com/package/audit-ci)
[![Build and test](https://github.com/IBM/audit-ci/actions/workflows/build.yml/badge.svg)](https://github.com/IBM/audit-ci/actions/workflows/build.yml)
[![CodeQL](https://github.com/IBM/audit-ci/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/IBM/audit-ci/actions/workflows/codeql-analysis.yml)

Run `npm audit`, `yarn audit`, `pnpm audit`, or `bun audit` in CI and halt the build when an
advisory at or above your chosen severity is found. Advisories you have reviewed and accepted can
be allowlisted by module, advisory ID, or dependency path.

## Quick start

Run `audit-ci` immediately after checkout, before installing dependencies, so a compromised
package's install scripts never execute in CI:

```sh
npx audit-ci@^8 --config ./audit-ci.jsonc
```

```jsonc
// audit-ci.jsonc
{
  // $schema enables completion and validation in your editor.
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "moderate": true,
  "allowlist": [
    // Axios denial of service https://github.com/advisories/GHSA-42xw-2xvc-qx8m
    "GHSA-42xw-2xvc-qx8m",
  ],
}
```

The config file documents your allowlist, supports code completion through `$schema`, and
centralizes configuration. All configuration lives there; CLI options were removed in v8. See
[Configuration](#configuration) and [Examples](#examples).

## Requirements

- Node >=22.13.0
- _(Optional)_ Yarn ^1.12.3 || Yarn >=2.4.0 (Yarn 4 requires >=4.0.1)
- _(Optional)_ PNPM >=4.3.0
- _(Optional)_ Bun >=1.2.15 (`bun audit`)

`audit-ci` selects the package manager automatically: it first reads `packageManager` from the
audited `package.json`, then falls back to `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
`pnpm-lock.yaml`, `bun.lock`, and `bun.lockb`, in that order. An explicit `package-manager` config
key takes precedence. If a project has both a `bun.lock` and a `yarn.lock`, it keeps auditing with
Yarn; set `"package-manager": "bun"` to force Bun.

## Installation

Run `audit-ci` in CI without installing it into your project:

```sh
# Pin to a major version to avoid breaking changes
npx audit-ci@^8 --config ./audit-ci.jsonc
yarn dlx audit-ci@^8 --config ./audit-ci.jsonc
pnpm dlx audit-ci@^8 --config ./audit-ci.jsonc
bunx audit-ci@^8 --config ./audit-ci.jsonc
```

Installing it as a devDependency also works, but CI may run a compromised dependency's
`postinstall` script before `audit-ci` gets a chance to audit:

```sh
npm install -D audit-ci
yarn add -D audit-ci
pnpm install -D audit-ci
bun add -D audit-ci
```

## CI examples

Any CI that can run a shell command works. Run `audit-ci` as early as possible, before
`npm install` / `yarn install` / `pnpm install` / `bun install`. The examples below assume moderate,
high, and critical vulnerabilities should fail the build.

### GitHub Actions

```yml
steps:
  - uses: actions/checkout@v7
  - name: Audit for vulnerabilities
    run: npx audit-ci@^8 --config ./audit-ci.jsonc
```

### CircleCI

```yml
steps:
  - checkout
  - run:
      name: run-audit-ci
      command: npx audit-ci@^8 --config ./audit-ci.jsonc
  - run:
      name: install-dependencies
      command: npm install --no-audit
```

Auditing only pull requests avoids failing `main` when a vulnerability has no fix yet. See
[this issue](https://github.com/IBM/audit-ci/issues/69).

### Bun

Bun projects are detected by `bun.lock` (or `bun.lockb`) and audited with `bun audit`, which
requires Bun >=1.2.15. The audit reads `bun.lock`, so `node_modules` does not need to exist:

```sh
bunx audit-ci@^8 --config ./audit-ci.jsonc
```

`"skip-dev": true` maps to `bun audit --production`, and `registry` / `extra-args` are passed
through. Bun's audit report has no dependency paths, so a path allowlist match names the vulnerable
module itself (for example `GHSA-pw2r-vq6v-hr8c|follow-redirects`), never a `>` chain.

Bun skips packages from a scoped registry that cannot answer npm's advisory endpoint and still
exits 0. `audit-ci` fails the audit when Bun reports `did not answer the audit request`;
`pass-enoaudit` does not apply because the rest of the audit did run.

## Configuration

### Config file

`audit-ci` reads JSON, JSONC, and JSON5. Every setting lives in the config file:

```jsonc
{
  // $schema provides completion and validation in IDEs.
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",

  // Pick the lowest severity to fail on; it includes all higher severities.
  // Set only one of low/moderate/high/critical.
  "moderate": true,

  // Modules, advisories, and dependency paths to allowlist.
  "allowlist": ["GHSA-42xw-2xvc-qx8m", "axios", "*|vite>*"],

  "package-manager": "auto", // "auto" | "npm" | "yarn" | "pnpm" | "bun"
  "report-type": "important", // "important" | "summary" | "full" | "failures" | "classified"
  "output-format": "text", // "text" | "json"
  "pass-enoaudit": false,
  "show-found": true,
  "show-not-found": true,
  // "registry": "https://registry.example.com", // Optional custom registry
  "retry-count": 5,
  "skip-dev": false,
  "extra-args": [],
}
```

> `directory` is resolved relative to where the command runs, not where the config file lives.

### CLI

The CLI accepts exactly:

| Option            | Description                        |
| ----------------- | ---------------------------------- |
| `--config <path>` | Path to the config file. Required. |
| `--help`          | Show usage.                        |
| `--version`       | Show the version number.           |

All configuration lives in the config file. Options that older versions accepted as flags map
directly to config keys (`-m` → `"moderate": true`, `--pass-enoaudit` → `"pass-enoaudit": true`,
...); see [Migrating to v8](#to-v8). Run `npx audit-ci --help` for usage.

Color output is disabled when the destination stream is not a TTY or when the `NO_COLOR`
environment variable is set to a non-empty value.

## Allowlisting

Allowlisting suppresses an advisory from the audit. Teams allowlist advisories when a fix is in
progress, there is no bandwidth to fix it, the risk is tolerable, the advisory is inaccurate, or
the vulnerable code is not actually used.

An allowlist contains one or more records, each in one of three formats:

- **module** (`axios`): suppresses all advisories caused _directly_ by `axios`, **not transitive
  advisories**.
- **advisory** (`GHSA-42xw-2xvc-qx8m`): suppresses all instances of a GitHub advisory ID.
- **path** (`GHSA-67mh-4wv8-2f99|@vitejs/plugin-react>vite>esbuild`):
  suppresses a specific, full dependency path, **with wildcard support**.

When `audit-ci` finds advisories at or above the configured level, the build fails:

```txt
Found vulnerable advisory paths:
GHSA-pw2r-vq6v-hr8c|axios>follow-redirects
GHSA-74fj-2j2h-c42q|axios>follow-redirects
GHSA-4w2v-q235-vp99|axios
GHSA-42xw-2xvc-qx8m|axios
GHSA-cph5-m8f7-6c5x|axios
Failed security audit due to high, moderate vulnerabilities.
Vulnerable advisories are:
https://github.com/advisories/GHSA-pw2r-vq6v-hr8c
https://github.com/advisories/GHSA-74fj-2j2h-c42q
https://github.com/advisories/GHSA-4w2v-q235-vp99
https://github.com/advisories/GHSA-42xw-2xvc-qx8m
https://github.com/advisories/GHSA-cph5-m8f7-6c5x
Exiting...
```

The approaches below are listed from most to least granular.

**Paths** — the most precise and secure option. If the same advisory appears later on a different
path, the build fails.

```jsonc
"allowlist": [
  "GHSA-pw2r-vq6v-hr8c|axios>follow-redirects",
  "GHSA-74fj-2j2h-c42q|axios>follow-redirects",
  "GHSA-4w2v-q235-vp99|axios",
  "GHSA-42xw-2xvc-qx8m|axios",
  "GHSA-cph5-m8f7-6c5x|axios"
]
```

**Advisory IDs** — useful when the advisory does not affect your application regardless of path,
and terser when the same advisory appears on many paths.

```jsonc
"allowlist": [
  "GHSA-pw2r-vq6v-hr8c",
  "GHSA-74fj-2j2h-c42q",
  "GHSA-4w2v-q235-vp99",
  "GHSA-42xw-2xvc-qx8m",
  "GHSA-cph5-m8f7-6c5x"
]
```

**Modules** — suppress all current and future advisories for a module. This is the broadest and
riskiest option; prefer a path record with a wildcard.

```jsonc
"allowlist": ["axios", "follow-redirects"]
```

**Wildcards** — path records may include any number of `*` wildcards. Use them for trusted
development-only dependencies such as `vite`. Unlike the module record `vite`, `*|vite>*` also
suppresses transitive dependency advisories.

Wildcard matching splits the record at every `*` and builds a regex matching anything at each
position. For example, `*|vite>*>*>example>*` is valid.

### Record formats

The simplest form is a string:

```jsonc
"allowlist": ["axios"]
```

An object form lets you add notes and an expiry:

```jsonc
"allowlist": [
  {
    "axios": {
      "active": true,
      "notes": "Ignore this until November 20th",
      "expiry": "20 November 2022 11:00"
    }
  }
]
```

Both forms can be mixed:

```jsonc
"allowlist": [
  {
    "axios": {
      "active": true,
      "notes": "Ignore this until November 20th",
      "expiry": "20 November 2022 11:00"
    }
  },
  "base64url"
]
```

An object may contain multiple module names, advisory IDs, or paths; each key is processed
independently with its own `active`, `expiry`, and `notes`.

Object records are active by default. Set `active` to `false` to disable one; an expired or invalid
`expiry` also disables it. In versions before 8, omitting `active` disabled object records — set
`active: false` explicitly when upgrading if they should stay disabled.

#### NSPRecord fields

| Attribute | Type             | Description                                               | Example                                                                                                                                                                                                                                                                                                                      |
| --------- | ---------------- | --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `active`  | boolean          | Whether the exception is active; defaults to `true`       | `true`                                                                                                                                                                                                                                                                                                                       |
| `expiry`  | string \| number | Human-readable date, or milliseconds since the UNIX Epoch | - `'2020-01-31'` <br> - `'2020/01/31'` <br> - `'01/31/2021, 11:03:58'` <br> - `'1 March 2016 15:00'` <br> - `'1 March 2016 3:00 pm'` <br> - `'2012-01-26T13:51:50.417-07:00'` <br> - `'Sun, 11 Jul 2021 03:03:13 GMT'` <br> - `'Thu Jan 26 2017 11:00:00 GMT+1100 (Australian Eastern Daylight Time)'` <br> - `327611110417` |
| `notes`   | string           | Notes related to the vulnerability.                       |

## Examples

### Fail on moderate, high, or critical, with an allowlist

```jsonc
// audit-ci.jsonc
{
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "moderate": true,
  "allowlist": [
    // Axios denial of service https://github.com/advisories/GHSA-42xw-2xvc-qx8m
    "GHSA-42xw-2xvc-qx8m",
    // esbuild's dev-server advisory does not affect Vite. Allowlist it for this
    // build chain only. https://github.com/advisories/GHSA-67mh-4wv8-2f99
    // Alternatively, allowlist "GHSA-67mh-4wv8-2f99" for all paths, or
    // "*|vite>*" for all transitive dependencies of "vite".
    "GHSA-67mh-4wv8-2f99|@vitejs/plugin-react>vite>esbuild",
  ],
}
```

```sh
npx audit-ci@^8 --config ./audit-ci.jsonc
```

### Fail on any vulnerability except one advisory and two modules, hide found allowlisted advisories

```json5
// JSON5 supports trailing commas and terser syntax than JSONC.
{
  $schema: "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  low: true,
  allowlist: ["GHSA-38f5-ghc2-fcmv", "lodash", "base64url"],
  "show-found": false,
}
```

```sh
yarn dlx audit-ci@^8 --config ./audit-ci.json5
```

### Fail on critical vulnerabilities with the full report

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "critical": true,
  "report-type": "full",
}
```

```sh
pnpm dlx audit-ci@^8 --config ./audit-ci.jsonc
```

### Never fail, but show the summary report

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "report-type": "summary",
}
```

```sh
npx audit-ci@^8 --config ./audit-ci.jsonc
```

### Show only the findings that fail the audit

`report-type: "failures"` prints audit-ci's filtered result instead of the package manager's raw
report: only advisories that fail after the allowlist and severity thresholds are applied, with
their advisory URLs and dependency paths. Allowlisted advisories and lower-severity advisories the
package manager rolls up into a higher-severity entry are excluded, so the printed report matches
the audit result. `important` and `full` remain the options for the package manager's own report,
and `summary` shows counts only.

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "moderate": true,
  "report-type": "failures",
}
```

```sh
npx audit-ci@^8 --config ./audit-ci.jsonc
```

With `"output-format": "json"`, it prints:

```json
{
  "advisories": [
    {
      "id": "GHSA-42xw-2xvc-qx8m",
      "url": "https://github.com/advisories/GHSA-42xw-2xvc-qx8m",
      "paths": ["example4", "example6>example4"]
    }
  ],
  "failedLevelsFound": ["moderate"]
}
```

### Classify findings and show a summary status

`report-type: "classified"` groups results into `unallowed`, `allowed`, `belowThreshold`, and
`stale` entries, and adds a `summary` with a status and count. `allowed` are failing-severity
findings suppressed by the allowlist; `belowThreshold` are findings below the configured severity
(including `info`); `stale` lists allowlist entries that matched nothing. The summary status is the
highest-priority category present: `vulnerabilities-found`, `suppressed-vulnerabilities`,
`stale-overrides`, or `none`. Only `unallowed` findings fail the audit.

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "moderate": true,
  "report-type": "classified",
}
```

```sh
npx audit-ci@^8 --config ./audit-ci.jsonc
```

With `"output-format": "json"`, each advisory entry has `id`, `url`, `severity`, `module`, `paths`,
and an optional `title`:

```json
{
  "allowed": [],
  "belowThreshold": [],
  "stale": { "modules": [], "advisories": [], "paths": [] },
  "unallowed": [
    {
      "id": "GHSA-42xw-2xvc-qx8m",
      "url": "https://github.com/advisories/GHSA-42xw-2xvc-qx8m",
      "severity": "moderate",
      "module": "axios",
      "title": "Axios denial of service",
      "paths": ["axios"]
    }
  ],
  "summary": { "status": "vulnerabilities-found", "count": 1 }
}
```

### Pass extra arguments to Yarn Berry (Yarn >=3.3.0)

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "extra-args": ["--exclude", "example"],
}
```

```sh
npx audit-ci@^8 --config ./audit-ci.jsonc
```

### Audit a different directory

`directory` sets which `package.json` to audit; `--config` still points at the configuration file.

```sh
npx audit-ci@^8 --config ./ci/audit-ci.jsonc
```

```jsonc
// ./ci/audit-ci.jsonc
{
  "$schema": "https://raw.githubusercontent.com/IBM/audit-ci/main/docs/schema.json",
  "directory": "./packages/app",
  "moderate": true,
  "package-manager": "pnpm",
  "allowlist": [
    "GHSA-42xw-2xvc-qx8m|example4",
    "GHSA-42xw-2xvc-qx8m|example5>example4",
    "*|example6>*",
  ],
}
```

## Programmatic use

In v8 the package is ESM-only. Programmatic consumers that used `require("audit-ci")` must switch to
an import or a dynamic `import()`. The `audit` functions throw when advisories at or above the
configured threshold are found:

```js
import { npmAudit } from "audit-ci";

await npmAudit({
  moderate: true,
  allowlist: ["GHSA-42xw-2xvc-qx8m"],
  directory: "./",
});
```

Use `yarnAudit` / `pnpmAudit` / `bunAudit` for the other package managers, or `runAuditCi()` to run
the CLI from `process.argv` (it sets the exit code instead of throwing).

### Custom reporters

`npmAudit`, `pnpmAudit`, and `bunAudit` accept a custom reporter callback; `yarnAudit` reporters
currently receive only `(summary, config)`. See
[`examples/table-reporter.mjs`](https://github.com/IBM/audit-ci/blob/main/examples/table-reporter.mjs)
for a standalone example that renders npm 7+ audit results as a `yarn audit`-style table using
[`cli-table3`](https://www.npmjs.com/package/cli-table3) (not a dependency of audit-ci).

A custom reporter replaces the default pass/fail reporter, so it must still throw when
`summary.failedLevelsFound` is non-empty. Note that audit-ci prints its built-in report before
invoking the custom reporter.

## Limitations

- Yarn Classic workspaces do not audit `devDependencies`. See
  [this issue](https://github.com/yarnpkg/yarn/issues/7047).
- Yarn 4.0.1+ emits an NDJSON advisory stream (Yarn 4.0.0 is not supported). `audit-ci` synthesizes
  severity counts for `important` and `summary` output and ignores deprecation-only entries. Path
  allowlists use the immediate dependents reported by Yarn, not full dependency chains. The root
  workspace is omitted from paths; named workspaces keep their names (for example,
  `GHSA-…|my-workspace>qs`). If an audit cannot run or its output cannot be understood, `audit-ci`
  fails instead of reporting success.
- `report-type: important` and `report-type: full` print the package manager's own report.
  Allowlisted advisories, and lower-severity advisories the package manager rolls up into a
  higher-severity parent, can still appear there; the allowlist and severity thresholds only
  control pass/fail. Use `report-type: failures` to print only the advisories that fail the audit
  (filtered by audit-ci, with advisory URLs and paths), or `report-type: summary` for counts only.
- Bun's audit report has no dependency paths: path allowlists match the vulnerable module itself
  (e.g. `GHSA-pw2r-vq6v-hr8c|follow-redirects`), not `>` chains. When `bun.lock` and `yarn.lock`
  both exist, auditing still uses Yarn unless `"package-manager": "bun"` is set. Packages from a
  scoped registry that cannot answer the audit request fail the audit (see [Bun](#bun)).

## Migrating

### To v8

Version 8 requires Node 22.13.0 or newer and publishes ESM only. **CLI options were removed**: the
CLI accepts only `--config <path>` (now required), `--help`, and `--version`. Move flags into the
config file; keys match the old option names:

| Removed option                      | Config-file replacement                                                           |
| ----------------------------------- | --------------------------------------------------------------------------------- |
| `-l` / `--low`                      | `"low": true`                                                                     |
| `-m` / `--moderate`                 | `"moderate": true`                                                                |
| `-h` / `--high`                     | `"high": true`                                                                    |
| `-c` / `--critical`                 | `"critical": true`                                                                |
| `-p` / `--package-manager`          | `"package-manager": "auto" \| "npm" \| "yarn" \| "pnpm" \| "bun"`                 |
| `-a` / `--allowlist`                | `"allowlist": ["example"]`                                                        |
| `-d` / `--directory`                | `"directory": "./"`                                                               |
| `-o` / `--output-format`            | `"output-format": "text" \| "json"`                                               |
| `-r` / `--report`                   | `"report-type": "full"`                                                           |
| `-s` / `--summary`                  | `"report-type": "summary"`                                                        |
| `--report-type`                     | `"report-type": "important" \| "summary" \| "full" \| "failures" \| "classified"` |
| `--show-found` / `--show-not-found` | `"show-found": true` / `"show-not-found": true`                                   |
| `--registry`                        | `"registry": "https://registry.example.com"`                                      |
| `--retry-count`                     | `"retry-count": 5`                                                                |
| `--pass-enoaudit`                   | `"pass-enoaudit": true`                                                           |
| `--skip-dev`                        | `"skip-dev": true`                                                                |
| `--extra-args`                      | `"extra-args": ["--offline"]`                                                     |

Values are type-checked: severities are booleans, `allowlist` and `extra-args` are arrays,
`retry-count` is a number, and `output-format` must be `"text"` or `"json"`.

For example, `npx audit-ci@^8 -m -a GHSA-42xw-2xvc-qx8m` becomes a config file with:

```jsonc
{ "moderate": true, "allowlist": ["GHSA-42xw-2xvc-qx8m"] }
```

Programmatic consumers must replace synchronous `require("audit-ci")` with ESM imports or a
CommonJS dynamic import. Projects that need the v7 CLI or CommonJS build can stay on `audit-ci@^7`.

### From v6 and earlier (codemod)

[`audit-ci` v6.0.0](https://github.com/IBM/audit-ci/releases/tag/v6.0.0) replaced NPM advisory
identifiers with GitHub identifiers, which are stable. A codemod migrates a config file in place:

```sh
npx @quinnturner/audit-ci-codemod
```

```txt
$ npx @quinnturner/audit-ci-codemod
Need to install the following packages:
  @quinnturner/audit-ci-codemod
Ok to proceed? (y) y
? What's the path for the audit-ci config? audit-ci.jsonc
Performed migration from advisories, whitelist, and path-whitelist to allowlist
Performed migration from NPM advisories to GitHub advisories
```

<https://github.com/quinnturner/audit-ci-codemod>

## FAQ

### What do I do when NPM/Yarn breaks my build while returning ENOAUDIT?

`"pass-enoaudit": true` passes when no audit runs because the registry returns ENOAUDIT. It is
`false` by default to avoid merging in a vulnerable package. Add it to the config file if passing
matters more to your project.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [Apache-2.0](LICENSE).
