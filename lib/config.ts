import { existsSync, readFileSync } from "node:fs";
import * as path from "node:path";
import { parseArgs } from "node:util";
import jju from "jju";
import Allowlist, { type AllowlistRecord } from "./allowlist.js";
import { mapVulnerabilityLevelInput, type VulnerabilityLevels } from "./map-vulnerability.js";

/** Rejects a value that is not one of the allowed literals, naming the field and the choices. */
function oneOfValue<T extends string>(label: string, allowed: readonly T[], value: string): T {
  if (!(allowed as readonly string[]).includes(value)) {
    throw new Error(
      `Invalid ${label}: ${value}. Should be \`[${allowed.map((option) => `'${option}'`).join(", ")}]\`.`,
    );
  }
  return value as T;
}

function mapExtraArgumentsInput(config: { "extra-args": string[] }) {
  // These args will often be flags for another command, so we
  // want to have some way of escaping args that start with a -.
  // We'll look for and remove a single backslash at the start, if present.
  return config["extra-args"].map((a) => a.replace(/^\\/, ""));
}

// Rather than exporting a weird union type, we resolve the type to a simple object.
type ComplexConfig = {
  /** The directory containing the package.json to audit */
  directory: string;
  /** show allowlisted advisories that are not found. */
  "show-not-found": boolean;
  /** Show allowlisted advisories that are found */
  "show-found": boolean;
  /** the registry to resolve packages by name and version */
  registry?: string;
  /** The format of the output of audit-ci */
  "output-format": "text" | "json";
  /** how the audit report is displayed. */
  "report-type": ReportType;
  /** The number of attempts audit-ci calls an unavailable registry before failing */
  "retry-count": number;
  /** Pass if no audit is performed due to the registry returning ENOAUDIT */
  "pass-enoaudit": boolean;
  /** skip devDependencies */
  "skip-dev": boolean;
  /** extra positional args for underlying audit command */
  "extra-args": string[];
  /** Package manager */
  "package-manager": "npm" | "yarn" | "pnpm" | "bun";
  /** An object containing a list of modules, advisories, and module paths that should not break the build if their vulnerability is found. */
  allowlist: Allowlist;
  /** The vulnerability levels to fail on, if `moderate` is set `true`, `high` and `critical` should be as well. */
  levels: { [K in keyof VulnerabilityLevels]: VulnerabilityLevels[K] };
  /**
   * A path to npm, uses npm from `$PATH` if not specified
   * @internal
   */
  _npm?: string;
  /**
   * A path to pnpm, uses pnpm from `$PATH` if not specified
   * @internal
   */
  _pnpm?: string;
  /**
   * A path to yarn, uses yarn from `$PATH` if not specified
   * @internal
   */
  _yarn?: string;
  /**
   * A path to bun, uses bun from `$PATH` if not specified
   * @internal
   */
  _bun?: string;
  /**
   * Suppress audit report output during internal commands such as sync
   * @internal
   */
  _quiet?: boolean;
  /**
   * Include failing advisory ids in the summary for internal commands such as sync
   * @internal
   */
  _includeFailingAdvisories?: boolean;
};

export type ReportType = "full" | "important" | "summary" | "failures";

const REPORT_TYPES: readonly ReportType[] = ["important", "full", "summary", "failures"];

export type AuditCiFullConfig = {
  [K in keyof ComplexConfig]: ComplexConfig[K];
};

type AuditCiConfigComplex = Omit<
  Partial<AuditCiFullConfig>,
  "levels" | "allowlist" | "package-manager"
> & {
  "package-manager"?: "auto" | "npm" | "yarn" | "pnpm" | "bun";
  allowlist?: AllowlistRecord[];
  low?: boolean;
  moderate?: boolean;
  high?: boolean;
  critical?: boolean;
};

export type AuditCiConfig = {
  [K in keyof AuditCiConfigComplex]: AuditCiConfigComplex[K];
};

function readPackageManagerFromManifest(
  directory: string,
): "npm" | "yarn" | "pnpm" | "bun" | undefined {
  try {
    const manifest: unknown = JSON.parse(
      readFileSync(path.resolve(directory, "package.json"), "utf8"),
    );
    if (!manifest || typeof manifest !== "object" || !("packageManager" in manifest)) {
      return undefined;
    }
    const field = manifest.packageManager;
    if (typeof field !== "string") {
      return undefined;
    }
    const name = /^(npm|yarn|pnpm|bun)@.+$/.exec(field.trim())?.[1];
    if (name === "npm" || name === "yarn" || name === "pnpm" || name === "bun") {
      return name;
    }
  } catch {
    // Missing or malformed manifests fall back to lockfile detection.
  }
  return undefined;
}

/**
 * @param pmArgument the package manager (including the `auto` option)
 * @param directory the directory where the package manager files exist
 * @returns the non-`auto` package manager
 */
function resolvePackageManagerType(
  pmArgument: "auto" | "npm" | "yarn" | "pnpm" | "bun",
  directory: string,
): "npm" | "yarn" | "pnpm" | "bun" {
  switch (pmArgument) {
    case "npm":
    case "pnpm":
    case "yarn":
    case "bun": {
      return pmArgument;
    }
    case "auto": {
      const manifestPackageManager = readPackageManagerFromManifest(directory);
      if (manifestPackageManager) {
        return manifestPackageManager;
      }
      const getPath = (file: string) => path.resolve(directory, file);
      const packageLockExists = existsSync(getPath("package-lock.json"));
      if (packageLockExists) {
        return "npm";
      }
      const shrinkwrapExists = existsSync(getPath("npm-shrinkwrap.json"));
      if (shrinkwrapExists) {
        return "npm";
      }
      const yarnLockExists = existsSync(getPath("yarn.lock"));
      if (yarnLockExists) {
        return "yarn";
      }
      const pnpmLockExists = existsSync(getPath("pnpm-lock.yaml"));
      if (pnpmLockExists) {
        return "pnpm";
      }
      const bunLockExists = existsSync(getPath("bun.lock")) || existsSync(getPath("bun.lockb"));
      if (bunLockExists) {
        return "bun";
      }
      throw new Error(
        "Cannot establish package-manager type. Set package.json#packageManager or add package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock, or bun.lockb.",
      );
    }
    default: {
      pmArgument satisfies never;
      throw new Error(`Unexpected package manager argument: ${pmArgument as string}`);
    }
  }
}

const defaults = {
  low: false,
  moderate: false,
  high: false,
  critical: false,
  "skip-dev": false,
  "pass-enoaudit": false,
  "retry-count": 5,
  "report-type": "important" as const,
  directory: "./",
  "package-manager": "auto" as const,
  "show-not-found": true,
  "show-found": true,
  registry: undefined,
  allowlist: [] as AllowlistRecord[],
  "output-format": "text" as const,
  "extra-args": [] as string[],
};

/** Config file keys accepted on top of the `defaults` keys. */
const KNOWN_CONFIG_KEYS = new Set([...Object.keys(defaults), "$schema"]);

const ALLOWLIST_CONTENT_KEYS = new Set(["active", "notes", "expiry"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function describeType(value: unknown): string {
  if (Array.isArray(value)) {
    return "array";
  }
  if (value === null) {
    return "null";
  }
  if (typeof value === "number" && !Number.isFinite(value)) {
    return String(value);
  }
  return typeof value;
}

function validateAllowlistValue(allowlist: unknown[], configPath: string): void {
  for (const [index, entry] of allowlist.entries()) {
    if (typeof entry === "string") {
      continue;
    }
    if (!isPlainObject(entry) || Object.keys(entry).length === 0) {
      throw new Error(
        `Invalid config value for 'allowlist' in ${configPath}: entry ${index} must be a string or a non-empty object, got ${describeType(entry)}.`,
      );
    }
    for (const [id, content] of Object.entries(entry)) {
      if (!isPlainObject(content)) {
        throw new Error(
          `Invalid config value for 'allowlist' entry '${id}' in ${configPath}: expected an object, got ${describeType(content)}.`,
        );
      }
      for (const [key, value] of Object.entries(content)) {
        if (!ALLOWLIST_CONTENT_KEYS.has(key)) {
          throw new Error(
            `Invalid config value for 'allowlist' entry '${id}' in ${configPath}: unknown key '${key}'.`,
          );
        }
        const expected =
          key === "active" ? "boolean" : key === "notes" ? "string" : "string or finite number";
        const matches =
          key === "active"
            ? typeof value === "boolean"
            : key === "notes"
              ? typeof value === "string"
              : typeof value === "string" || (typeof value === "number" && Number.isFinite(value));
        if (!matches) {
          throw new Error(
            `Invalid config value for 'allowlist' entry '${id}' key '${key}' in ${configPath}: expected ${expected}, got ${describeType(value)}.`,
          );
        }
      }
    }
  }
}

function validateExtraArgsValue(extraArgs: unknown[], configPath: string): void {
  for (const [index, value] of extraArgs.entries()) {
    if (typeof value !== "string") {
      throw new Error(
        `Invalid config value for 'extra-args' in ${configPath}: expected an array of strings, got ${describeType(value)} at index ${index}.`,
      );
    }
  }
}

/** The value shape accepted for a config key, derived from its default value. */
function expectedConfigValueType(key: string): "array" | "boolean" | "number" | "string" {
  const defaultValue = (defaults as Record<string, unknown>)[key];
  if (Array.isArray(defaultValue)) {
    return "array";
  }
  // `registry` has no default value; it is a string when set.
  if (defaultValue === undefined) {
    return "string";
  }
  return typeof defaultValue as "boolean" | "number" | "string";
}

/** CLI options removed in v8, mapped to the config file key that replaces them. */
const REMOVED_OPTIONS: Record<string, string> = {
  l: '"low": true',
  low: '"low": true',
  m: '"moderate": true',
  moderate: '"moderate": true',
  h: '"high": true',
  high: '"high": true',
  c: '"critical": true',
  critical: '"critical": true',
  p: '"package-manager": "npm"',
  "package-manager": '"package-manager": "npm"',
  r: '"report-type": "full"',
  report: '"report-type": "full"',
  s: '"report-type": "summary"',
  summary: '"report-type": "summary"',
  a: '"allowlist": ["example"]',
  allowlist: '"allowlist": ["example"]',
  d: '"directory": "./"',
  directory: '"directory": "./"',
  o: '"output-format": "json"',
  "output-format": '"output-format": "json"',
  "show-found": '"show-found": true',
  "show-not-found": '"show-not-found": true',
  registry: '"registry": "https://registry.example.com"',
  "report-type": '"report-type": "important"',
  "retry-count": '"retry-count": 5',
  "pass-enoaudit": '"pass-enoaudit": true',
  "skip-dev": '"skip-dev": true',
  "extra-args": '"extra-args": ["--offline"]',
};

const HELP_TEXT = `Audits NPM, Yarn, PNPM, and Bun projects in CI environments.

Usage:
  audit-ci --config <path>
  audit-ci sync --config <path>

Commands:
  sync             Add current failing advisories to the config file allowlist and remove stale entries.

Options:
  --config <path>  Path to the configuration file (JSON, JSONC, or JSON5). Required.
  --help           Show this help message.
  --version        Show the version number.

All configuration lives in the config file; CLI options were removed in v8.
See https://github.com/IBM/audit-ci#configuration for supported keys.`;

type CliCommand = "audit" | "sync";

function parseCliArguments(): {
  command: CliCommand;
  values: { config?: string; help?: boolean; version?: boolean };
} {
  try {
    const parsed = parseArgs({
      args: process.argv.slice(2),
      allowPositionals: true,
      options: {
        config: { type: "string" },
        help: { type: "boolean" },
        version: { type: "boolean" },
      },
      strict: true,
    });
    const [positional, ...extraPositionals] = parsed.positionals;
    if (positional === undefined) {
      return { command: "audit", values: parsed.values };
    }
    if (positional === "sync" && extraPositionals.length === 0) {
      return { command: "sync", values: parsed.values };
    }
    throw new Error(
      `Unexpected argument '${parsed.positionals.join(" ")}'. Use \`audit-ci sync --config <path>\` or \`audit-ci --config <path>\`.`,
    );
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    const [, removedOption] = /Unknown option '(-{1,2}[^']+)'/.exec(message) ?? [];
    const replacement = removedOption
      ? REMOVED_OPTIONS[removedOption.replace(/^-+/, "")]
      : undefined;
    if (removedOption && replacement) {
      throw new Error(
        `${removedOption} was removed in v8. Add ${replacement} to your audit-ci config file instead.\n\n` +
          "See https://github.com/IBM/audit-ci#to-v8.",
        { cause: error },
      );
    }
    throw new Error(
      `${message}\n\naudit-ci accepts only \`--config <path>\`, an optional \`sync\` command, \`--help\`, and \`--version\`; ` +
        "all configuration lives in the config file.\nSee https://github.com/IBM/audit-ci#configuration.",
      { cause: error },
    );
  }
}

export function mapAuditCiConfigToAuditCiFullConfig(config: AuditCiConfig): AuditCiFullConfig {
  const packageManager = config["package-manager"] ?? defaults["package-manager"];
  const directory = config.directory ?? defaults.directory;

  const resolvedPackageManager = resolvePackageManagerType(packageManager, directory);

  const allowlist = Allowlist.mapConfigToAllowlist({
    allowlist: config.allowlist ?? defaults.allowlist,
  });

  const levels = mapVulnerabilityLevelInput({
    low: config.low ?? defaults.low,
    moderate: config.moderate ?? defaults.moderate,
    high: config.high ?? defaults.high,
    critical: config.critical ?? defaults.critical,
  });

  const fullConfig: AuditCiFullConfig = {
    "skip-dev": config["skip-dev"] ?? defaults["skip-dev"],
    "pass-enoaudit": config["pass-enoaudit"] ?? defaults["pass-enoaudit"],
    "retry-count": config["retry-count"] ?? defaults["retry-count"],
    "report-type": oneOfValue(
      "report type",
      REPORT_TYPES,
      config["report-type"] ?? defaults["report-type"],
    ),
    "package-manager": resolvedPackageManager,
    directory,
    registry: config.registry ?? defaults.registry,
    "show-not-found": config["show-not-found"] ?? defaults["show-not-found"],
    "show-found": config["show-found"] ?? defaults["show-found"],
    "output-format": oneOfValue(
      "output format",
      ["text", "json"] as const,
      config["output-format"] ?? defaults["output-format"],
    ),
    allowlist,
    levels,
    "extra-args": config["extra-args"] ?? defaults["extra-args"],
    _npm: config._npm,
    _yarn: config._yarn,
    _pnpm: config._pnpm,
    _bun: config._bun,
  };
  return fullConfig;
}

export interface LoadedConfigFile {
  configPath: string;
  config: AuditCiFullConfig;
  rawConfig: Record<string, unknown>;
  rawText: string;
}

export type CliAction =
  | { command: "audit"; config: AuditCiFullConfig }
  | ({ command: "sync" } & LoadedConfigFile);

function loadConfigFile(configPath: string): LoadedConfigFile {
  let rawText: string;
  let config: unknown;
  try {
    // Supports JSON, JSONC, & JSON5
    rawText = readFileSync(configPath, "utf8");
    config = jju.parse(rawText);
  } catch (error: unknown) {
    throw new Error(
      `Cannot read config file ${configPath}: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error(`Invalid config file ${configPath}: expected a JSON object.`);
  }

  for (const [key, value] of Object.entries(config as Record<string, unknown>)) {
    if (!KNOWN_CONFIG_KEYS.has(key)) {
      throw new Error(
        `Unknown config key '${key}' in ${configPath}.\n\n` +
          "See https://github.com/IBM/audit-ci#configuration for the supported keys.",
      );
    }
    const expected = expectedConfigValueType(key);
    const actual = Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
    if (expected !== actual) {
      throw new Error(
        `Invalid config value for '${key}' in ${configPath}: expected ${expected}, got ${actual}.`,
      );
    }
    if (key === "allowlist") {
      validateAllowlistValue(value as unknown[], configPath);
    } else if (key === "extra-args") {
      validateExtraArgsValue(value as unknown[], configPath);
    }
  }

  const rawConfig = config as Record<string, unknown>;
  const auditCiConfig = config as AuditCiConfig;
  const extraArgs = auditCiConfig["extra-args"];
  const configForMapping =
    extraArgs === undefined
      ? auditCiConfig
      : {
          ...auditCiConfig,
          "extra-args": mapExtraArgumentsInput({ "extra-args": extraArgs }),
        };

  return {
    configPath,
    config: mapAuditCiConfigToAuditCiFullConfig(configForMapping),
    rawConfig,
    rawText,
  };
}

/**
 * Parses the CLI and loads its config: `audit-ci [sync] --config <path>`.
 *
 * Returns `undefined` when `--help` or `--version` was handled and no command should run.
 */
export async function runCliCommand(): Promise<CliAction | undefined> {
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  ) as { version: string };

  const { command, values } = parseCliArguments();

  if (values.help) {
    console.log(HELP_TEXT);
    return undefined;
  }
  if (values.version) {
    console.log(version);
    return undefined;
  }

  const configPath = values.config;
  if (configPath === undefined) {
    throw new Error(
      "audit-ci requires a config file. Pass one with `--config <path>`, for example " +
        "`audit-ci --config ./audit-ci.jsonc`.\n\nSee https://github.com/IBM/audit-ci#configuration.",
    );
  }

  const loaded = loadConfigFile(configPath);
  return command === "sync" ? { command, ...loaded } : { command, config: loaded.config };
}

/**
 * Runs the CLI and returns its mapped config: `audit-ci --config <path>`.
 *
 * Returns `undefined` when `--help` or `--version` was handled and no audit should run.
 */
export async function runCli(): Promise<AuditCiFullConfig | undefined> {
  const action = await runCliCommand();
  return action?.config;
}
